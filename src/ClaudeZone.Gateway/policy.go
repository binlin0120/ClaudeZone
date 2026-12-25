package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Injected via -ldflags at build time so Gateway shares exact candidate version & commit (CZ-41).
var (
	buildVersion = "0.1.2"
	buildCommit  = "local"
	// CZ-14: Production builds ALWAYS forbid AllowLocalTestTargets! Only go test enables this via test_mode_test.go init().
	allowLocalTestTargetsBuildFlag = false
)

var (
	errGatewayClosed  = errors.New("gateway_closed")
	errGatewayTripped = errors.New("gateway_tripped")
	errPolicyInvalid  = errors.New("invalid_policy")
	errForbiddenDest  = errors.New("forbidden_destination")
)

var nonPublicIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), // Clash / Mihomo / Sing-box Fake-IP!
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

func isFakeIP(addr netip.Addr) bool {
	return addr.Is4() && fakeIPPrefix.Contains(addr)
}

func isPublicIPv4(addr netip.Addr) bool {
	if !addr.Is4() || !addr.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonPublicIPv4Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// independentProbeOrigin returns the normalized independent host identity for vote deduplication (CZ-14).
// Multiple URL paths on the same host (or same IP) count as ONLY ONE vote!
func independentProbeOrigin(rawUrl string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawUrl))
	if err != nil || u.Host == "" {
		return "", "", errors.New("invalid_probe_url")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", "", errors.New("invalid_probe_host")
	}
	return scheme, host, nil
}

type UpstreamSpec struct {
	Protocol string `json:"protocol"` // "http", "https", "socks5"
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (u UpstreamSpec) Validate(allowLocalTest bool) error {
	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	switch proto {
	case "http", "https", "socks5":
	case "vmess", "vless", "trojan", "ss":
		if _, err := options(u); err != nil {
			return err
		}
	default:
		return errors.New("unsupported_upstream_protocol")
	}
	if u.Host == "" || len(u.Host) > 253 || strings.ContainsAny(u.Host, " \r\n\t\x00/@\\") {
		return errors.New("invalid_upstream_host")
	}
	if u.Port == 0 {
		return errors.New("invalid_upstream_port")
	}
	if ip, err := netip.ParseAddr(u.Host); err == nil {
		if isFakeIP(ip) {
			return errors.New("fake_ip_upstream_rejected")
		}
		if !allowLocalTest && !isPublicIPv4(ip) {
			return errors.New("non_public_upstream_ip")
		}
	}
	return nil
}

type GatewayPolicy struct {
	RunID                 string        `json:"runId"`
	ListenPort            int           `json:"listenPort"`
	PhysicalIfIndex       uint32        `json:"physicalIfIndex"`
	BootstrapDnsServers   []string      `json:"bootstrapDnsServers,omitempty"`
	FirstHop              UpstreamSpec  `json:"firstHop"`
	FinalHop              *UpstreamSpec `json:"finalHop,omitempty"`
	ExpectedExitIPv4      string        `json:"expectedExitIPv4"`
	ProbeUrls             []string      `json:"probeUrls,omitempty"`
	MinAgreeingProbes     int           `json:"minAgreeingProbes,omitempty"`
	AllowLocalTestTargets bool          `json:"allowLocalTestTargets,omitempty"`
}

func (p *GatewayPolicy) NormalizeAndValidate() error {
	if p.RunID == "" {
		return errPolicyInvalid
	}
	// CZ-14: Production binaries MUST reject allowLocalTestTargets unconditionally!
	if p.AllowLocalTestTargets && !allowLocalTestTargetsBuildFlag {
		return errors.New("local_test_targets_forbidden_in_production")
	}
	if p.ListenPort < 0 || p.ListenPort > 65535 {
		return errPolicyInvalid
	}
	// CZ-13: In production (!AllowLocalTestTargets), a non-zero verified physical interface index is MANDATORY!
	if !p.AllowLocalTestTargets && p.PhysicalIfIndex == 0 {
		return errors.New("physical_if_index_required")
	}
	if err := p.FirstHop.Validate(p.AllowLocalTestTargets); err != nil {
		return err
	}
	if p.FinalHop != nil {
		if err := p.FinalHop.Validate(p.AllowLocalTestTargets); err != nil {
			return err
		}
	}
	exitIP, err := netip.ParseAddr(strings.TrimSpace(p.ExpectedExitIPv4))
	if err != nil {
		return errors.New("invalid_expected_exit_ip")
	}
	if !p.AllowLocalTestTargets && !isPublicIPv4(exitIP) {
		return errors.New("expected_exit_not_public_ipv4")
	}
	if p.MinAgreeingProbes < 2 {
		p.MinAgreeingProbes = 2
	}
	if len(p.ProbeUrls) == 0 {
		p.ProbeUrls = []string{
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://api.ipify.org/",
			"https://ipv4.icanhazip.com/",
			"https://ifconfig.me/ip",
		}
	}

	// CZ-14: Enforce HTTPS-only in production and verify >= MinAgreeingProbes DISTINCT independent hosts!
	distinctOrigins := make(map[string]struct{})
	for _, rawUrl := range p.ProbeUrls {
		scheme, host, err := independentProbeOrigin(rawUrl)
		if err != nil {
			return err
		}
		if !p.AllowLocalTestTargets && scheme != "https" {
			return errors.New("non_https_probe_rejected")
		}
		if scheme != "https" && scheme != "http" {
			return errors.New("invalid_probe_scheme")
		}
		distinctOrigins[host] = struct{}{}
	}
	if len(distinctOrigins) < p.MinAgreeingProbes {
		return errors.New("insufficient_independent_probe_origins")
	}

	if len(p.BootstrapDnsServers) == 0 {
		p.BootstrapDnsServers = []string{"223.5.5.5", "1.1.1.1"}
	}
	return nil
}

func (p GatewayPolicy) Fingerprint() string {
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type TripMetrics struct {
	Tripped            bool   `json:"tripped"`
	Reason             string `json:"reason,omitempty"`
	DetectedAtUnixMs   int64  `json:"detectedAtUnixMs,omitempty"`
	TrippedAtUnixMs    int64  `json:"trippedAtUnixMs,omitempty"`
	FirstRejectedMs    int64  `json:"firstRejectedUnixMs,omitempty"`
	ClosedActiveFlows  int    `json:"closedActiveFlows"`
	ActiveFlowsCurrent int    `json:"activeFlowsCurrent"`
	Epoch              uint64 `json:"epoch"`
}

// FlowTracker tracks all active long-lived TCP connections and revokes them atomically on Trip/Lease expiry (CZ-11, CZ-12).
type FlowTracker struct {
	mu              sync.Mutex
	epoch           uint64
	ctx             context.Context
	cancel          context.CancelFunc
	verifiedUntil   time.Time
	leaseUntil      time.Time
	tripped         bool
	tripReason      string
	detectedAtMs    int64
	trippedAtMs     int64
	firstRejectedMs int64
	lastClosedCnt   int
	timer           *time.Timer
	conns           map[io.Closer]struct{}
}

func NewFlowTracker() *FlowTracker {
	ctx, cancel := context.WithCancel(context.Background())
	return &FlowTracker{
		epoch:  1,
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[io.Closer]struct{}),
	}
}

func (f *FlowTracker) MarkVerified(validFor time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tripped = false
	f.tripReason = ""
	f.firstRejectedMs = 0
	f.verifiedUntil = time.Now().Add(validFor)
}

func (f *FlowTracker) RenewLease(seconds int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if seconds < 1 || seconds > 60 {
		return errPolicyInvalid
	}
	now := time.Now()
	if f.tripped || !now.Before(f.verifiedUntil) {
		return errGatewayClosed
	}
	dur := time.Duration(seconds) * time.Second
	if rem := time.Until(f.verifiedUntil); rem < dur {
		dur = rem
	}
	f.leaseUntil = now.Add(dur)
	if f.timer != nil {
		f.timer.Stop()
	}
	epoch := f.epoch
	f.timer = time.AfterFunc(dur, func() {
		f.mu.Lock()
		if f.epoch == epoch && !time.Now().Before(f.leaseUntil) {
			closers := f.revokeLocked("lease_expired", time.Now().UnixMilli())
			f.mu.Unlock()
			closeAll(closers)
			return
		}
		f.mu.Unlock()
	})
	return nil
}

func (f *FlowTracker) AllowForwarding() (uint64, context.Context, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	ok := !f.tripped && now.Before(f.verifiedUntil) && now.Before(f.leaseUntil)
	if !ok && f.tripped && f.firstRejectedMs == 0 {
		f.firstRejectedMs = now.UnixMilli()
	}
	return f.epoch, f.ctx, ok
}

func (f *FlowTracker) Register(epoch uint64, c io.Closer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.tripped || f.epoch != epoch || !now.Before(f.verifiedUntil) || !now.Before(f.leaseUntil) {
		if f.tripped && f.firstRejectedMs == 0 {
			f.firstRejectedMs = now.UnixMilli()
		}
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *FlowTracker) Unregister(c io.Closer) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

func (f *FlowTracker) Trip(reason string) TripMetrics {
	return f.TripAt(reason, time.Now().UnixMilli())
}

func (f *FlowTracker) TripAt(reason string, detectedAtMs int64) TripMetrics {
	f.mu.Lock()
	closers := f.revokeLocked(reason, detectedAtMs)
	metrics := f.metricsLocked()
	f.mu.Unlock()
	closeAll(closers)
	return metrics
}

func (f *FlowTracker) Metrics() TripMetrics {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.metricsLocked()
}

func (f *FlowTracker) metricsLocked() TripMetrics {
	return TripMetrics{
		Tripped:            f.tripped,
		Reason:             f.tripReason,
		DetectedAtUnixMs:   f.detectedAtMs,
		TrippedAtUnixMs:    f.trippedAtMs,
		FirstRejectedMs:    f.firstRejectedMs,
		ClosedActiveFlows:  f.lastClosedCnt,
		ActiveFlowsCurrent: len(f.conns),
		Epoch:              f.epoch,
	}
}

func (f *FlowTracker) revokeLocked(reason string, detectedAtMs int64) []io.Closer {
	f.tripped = true
	f.tripReason = reason
	f.detectedAtMs = detectedAtMs
	f.trippedAtMs = time.Now().UnixMilli()
	f.verifiedUntil = time.Time{}
	f.leaseUntil = time.Time{}
	f.epoch++
	f.cancel()
	f.ctx, f.cancel = context.WithCancel(context.Background())
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	closers := make([]io.Closer, 0, len(f.conns))
	for c := range f.conns {
		closers = append(closers, c)
	}
	f.lastClosedCnt = len(closers)
	f.conns = make(map[io.Closer]struct{})
	return closers
}

func closeAll(closers []io.Closer) {
	for _, c := range closers {
		_ = c.Close()
	}
}
