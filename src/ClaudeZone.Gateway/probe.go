package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type ProbeSourceResult struct {
	ElapsedMs       int64  `json:"elapsedMs,omitempty"`
	Url             string `json:"url"`
	Origin          string `json:"origin"`
	Ok              bool   `json:"ok"`
	Observed        string `json:"observedIp,omitempty"`
	ObservedCountry string `json:"observedCountry,omitempty"`
	Error           string `json:"error,omitempty"`
}

type ExitProbeReport struct {
	Region           *exitRegion         `json:"region,omitempty"`
	Passed           bool                `json:"passed"`
	Code             string              `json:"code"`
	ExpectedExitIPv4 string              `json:"expectedExitIPv4"`
	ObservedExitIPv4 string              `json:"observedExitIPv4,omitempty"`
	AgreeingSources  int                 `json:"agreeingSources"`
	RequiredSources  int                 `json:"requiredSources"`
	ObservedCountry  string              `json:"observedCountry,omitempty"`
	DetectedAtUnixMs int64               `json:"detectedAtUnixMs,omitempty"`
	CheckedAtUtc     string              `json:"checkedAtUtc"`
	Sources          []ProbeSourceResult `json:"sources"`
}

// RunStrictMultiSourceProbe (CZ-11, CZ-14):
// 1) Deduplicates votes strictly by INDEPENDENT ORIGIN (host); same host with multiple paths = 1 vote max!
// 2) IMMEDIATE FIRST-MISMATCH TRIP (CZ-11): The instant ANY source observes an IP != ExpectedExitIPv4,
//    immediately calls tracker.TripAt("exit_ip_mismatch", detectedMs) AND cancels all remaining slow probes!
// 3) LOSE-CONSENSUS IMMEDIATE REVOKE (CZ-11): If agreeing independent origins < MinAgreeingProbes,
//    immediately calls tracker.Trip("insufficient_probe_consensus") so a stale lease can NEVER remain active!
func RunStrictMultiSourceProbe(
	ctx context.Context,
	policy GatewayPolicy,
	dialer *RouteDialer,
	tracker *FlowTracker,
	validFor time.Duration,
) ExitProbeReport {
	expected := strings.TrimSpace(policy.ExpectedExitIPv4)
	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()

	n := len(policy.ProbeUrls)
	ch := make(chan ProbeSourceResult, n)

	for _, rawUrl := range policy.ProbeUrls {
		go func(u string) {
			_, origin, _ := independentProbeOrigin(u)
			started := time.Now()
			ip, country, err := querySingleExitProbe(probeCtx, u, dialer)
			if err != nil {
				ch <- ProbeSourceResult{Url: u, Origin: origin, Ok: false, Error: err.Error()}
				return
			}
			ch <- ProbeSourceResult{Url: u, Origin: origin, Ok: true, ElapsedMs: max(1, time.Since(started).Milliseconds()), Observed: ip.String(), ObservedCountry: country}
		}(rawUrl)
	}

	results := make([]ProbeSourceResult, 0, n)
	agreeingOrigins := make(map[string]struct{})
	observedCountry := ""
	observedIP := ""

	for i := 0; i < n; i++ {
		r := <-ch
		results = append(results, r)
		if !r.Ok {
			continue
		}
		if r.ObservedCountry != "" && observedCountry == "" {
			observedCountry = r.ObservedCountry
		}
		if r.Observed != expected {
			// CZ-11: DO NOT WAIT FOR SLOW SOURCES! Trip IMMEDIATELY and cancel remaining probes!
			detectedMs := time.Now().UnixMilli()
			tracker.TripAt("exit_ip_mismatch", detectedMs)
			probeCancel()
			return ExitProbeReport{
				Passed:           false,
				Code:             "EXIT_IP_MISMATCH",
				ExpectedExitIPv4: expected,
				ObservedExitIPv4: r.Observed,
				AgreeingSources:  len(agreeingOrigins),
				RequiredSources:  policy.MinAgreeingProbes,
				ObservedCountry:  observedCountry,
				DetectedAtUnixMs: detectedMs,
				CheckedAtUtc:     time.Now().UTC().Format(time.RFC3339),
				Sources:          results,
			}
		}
		if observedIP == "" {
			observedIP = r.Observed
		}
		if r.Origin != "" {
			agreeingOrigins[r.Origin] = struct{}{}
		}
	}

	agreeingCount := len(agreeingOrigins)
	report := ExitProbeReport{
		ExpectedExitIPv4: expected,
		ObservedExitIPv4: observedIP,
		AgreeingSources:  agreeingCount,
		RequiredSources:  policy.MinAgreeingProbes,
		ObservedCountry:  observedCountry,
		CheckedAtUtc:     time.Now().UTC().Format(time.RFC3339),
		Sources:          results,
	}

	if agreeingCount < policy.MinAgreeingProbes {
		// CZ-11: Immediately revoke any active prior lease on consensus loss!
		detectedMs := time.Now().UnixMilli()
		code := "INSUFFICIENT_PROBE_CONSENSUS"
		if agreeingCount == 1 {
			code = "SINGLE_PROBE_REJECTED"
		}
		tracker.TripAt(strings.ToLower(code), detectedMs)
		report.Passed = false
		report.Code = code
		report.DetectedAtUnixMs = detectedMs
		return report
	}

	tracker.MarkVerified(validFor)
	report.Passed = true
	report.Code = "PASSED"
	return report
}

func querySingleExitProbe(ctx context.Context, rawUrl string, dialer *RouteDialer) (netip.Addr, string, error) {
	body, parsed, err := probeBody(ctx, rawUrl, dialer)
	if err != nil {
		return netip.Addr{}, "", err
	}
	ipText, country := extractIPv4AndRegionFromProbeBody(parsed.Path, string(body))
	ip, err := netip.ParseAddr(ipText)
	if err != nil || !ip.Is4() {
		return netip.Addr{}, "", errors.New("probe_invalid_ip_body")
	}
	return ip, country, nil
}

func extractIPv4AndRegionFromProbeBody(path, body string) (string, string) {
	trimmed := strings.TrimSpace(body)
	if strings.Contains(path, "cdn-cgi/trace") {
		var ipVal, locVal string
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if val, ok := strings.CutPrefix(line, "ip="); ok {
				ipVal = strings.TrimSpace(val)
			} else if val, ok := strings.CutPrefix(line, "loc="); ok {
				locVal = strings.TrimSpace(val)
			}
		}
		return ipVal, locVal
	}
	return trimmed, ""
}

func probeBody(ctx context.Context, rawUrl string, dialer *RouteDialer) ([]byte, *url.URL, error) {
	parsed, err := url.Parse(rawUrl)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, nil, errors.New("invalid_probe_url")
	}
	host := parsed.Hostname()
	portStr := parsed.Port()
	var port uint16
	if portStr == "" {
		if parsed.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, nil, errors.New("invalid_probe_port")
		}
		port = uint16(p)
	}

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialThroughRoute(dctx, host, port)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect_disallowed")
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawUrl, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || resp.StatusCode != http.StatusOK || len(body) > 4096 {
		return nil, nil, errors.New("probe_http_error")
	}

	return body, parsed, nil
}
