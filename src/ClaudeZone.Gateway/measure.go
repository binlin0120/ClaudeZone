package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

type observation struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	Millis  int64  `json:"millis"`
}

var (
	errFirstAuth    = errors.New("first_auth_failed")
	errFinalAuth    = errors.New("final_auth_failed")
	errExitMismatch = errors.New("inconsistent_exit")
	errResolveNode  = errors.New("resolve_node")
	errNoConsensus  = errors.New("no_consensus")
)

// Only fixed categories cross the control pipe; never expose a URL or transport error.
func measurementCode(err error) string {
	for _, known := range []error{errFirstAuth, errFinalAuth, errPolicyInvalid, errResolveNode, errFirstHopFailed, errFinalHopFailed, errExitMismatch, errNoConsensus} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "probe_failed"
}

func agreement(results []observation) (observation, error) {
	var out observation
	count := 0
	for _, v := range results {
		if v.IP == "" {
			continue
		}
		if out.IP != "" && v.IP != out.IP {
			return observation{}, errExitMismatch
		}
		out.IP = v.IP
		if v.Country != "" {
			out.Country = v.Country
		}
		out.Millis += v.Millis
		count++
	}
	if count < 2 {
		return observation{}, errNoConsensus
	}
	out.Millis /= int64(count)
	return out, nil
}

// Preflight only: fixed independent HTTPS destinations, no inbound socket, tracker or lease.
func measureExit(input io.Reader, output io.Writer) error {
	var request struct {
		Physical uint32        `json:"physicalIfIndex"`
		DNS      []string      `json:"bootstrapDnsServers"`
		First    UpstreamSpec  `json:"firstHop"`
		Last     *UpstreamSpec `json:"finalHop"`
	}
	scan := bufio.NewScanner(io.LimitReader(input, 32769))
	if !scan.Scan() || len(scan.Bytes()) > 32768 || decodeStrictJSON(scan.Bytes(), &request) != nil || request.Physical == 0 {
		return errPolicyInvalid
	}
	if request.First.Validate(false) != nil || (request.Last != nil && request.Last.Validate(false) != nil) {
		return errPolicyInvalid
	}
	p := GatewayPolicy{PhysicalIfIndex: request.Physical, BootstrapDnsServers: request.DNS, FirstHop: request.First, FinalHop: request.Last}
	if len(p.BootstrapDnsServers) == 0 {
		p.BootstrapDnsServers = []string{"223.5.5.5", "1.1.1.1"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	dialer := NewRouteDialer(p)
	if _, err := dialer.ResolveAndPinFirstHop(ctx); err != nil {
		return errResolveNode
	}
	urls := []string{"https://www.cloudflare.com/cdn-cgi/trace", "https://api.ipify.org/", "https://ipv4.icanhazip.com/"}
	type attempt struct {
		value observation
		err   error
	}
	ch := make(chan attempt, len(urls))
	for _, u := range urls {
		go func() {
			start := time.Now()
			ip, country, err := querySingleExitProbe(ctx, u, dialer)
			if err != nil || !isPublicIPv4(ip) {
				ch <- attempt{err: err}
				return
			}
			ch <- attempt{value: observation{ip.String(), country, max(1, time.Since(start).Milliseconds())}}
		}()
	}
	var results []observation
	firstFailures, finalFailures := 0, 0
	var firstAuth, finalAuth bool
	for range urls {
		select {
		case v := <-ch:
			results = append(results, v.value)
			if errors.Is(v.err, errFirstHopFailed) {
				firstFailures++
				firstAuth = firstAuth || errors.Is(v.err, errProxyAuthFail)
			} else if errors.Is(v.err, errFinalHopFailed) {
				finalFailures++
				finalAuth = finalAuth || errors.Is(v.err, errProxyAuthFail)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if firstAuth {
		return errFirstAuth
	}
	if finalAuth {
		return errFinalAuth
	}
	if firstFailures == len(urls) {
		return errFirstHopFailed
	}
	if finalFailures == len(urls) {
		return errFinalHopFailed
	}
	out, err := agreement(results)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(out)
}
