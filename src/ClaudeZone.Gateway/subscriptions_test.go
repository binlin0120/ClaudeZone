package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess/vless"
)

func TestSubscriptionDialUsesProvidedSocket(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, err := openTunnel(context.Background(), a, UpstreamSpec{Protocol: "vless", Host: "server.invalid", Port: 443, Password: `{"secret":"00000000-0000-4000-a000-000000000001"}`}, "destination.invalid", 8443)
		done <- err
	}()
	req, err := vless.ReadRequest(b)
	if err != nil || req.Destination.Fqdn != "destination.invalid" || req.Destination.Port != 8443 || req.UUID[15] != 1 {
		t.Fatalf("unexpected destination: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestMeasurementConsensusAndConstraints(t *testing.T) {
	a := observation{"1.1.1.1", "US", 100}
	b := observation{"1.1.1.1", "", 200}
	other := observation{"8.8.8.8", "", 10}
	for _, rows := range [][]observation{{a, {}}, {a, b, other}, {other, b, a}} {
		if _, err := agreement(rows); err == nil {
			t.Fatal("accepted inconsistent or single response")
		}
	}
	out, err := agreement([]observation{{}, a, b})
	if err != nil || out.Millis != 150 || out.Country != "US" {
		t.Fatal("consistent observations")
	}
	var buffer bytes.Buffer
	if measureExit(bytes.NewBufferString(`{"physicalIfIndex":1,"firstHop":{"protocol":"http","host":"127.0.0.1","port":8899}}`), &buffer) == nil || buffer.Len() != 0 {
		t.Fatal("invalid preflight")
	}
	for _, opt := range []UpstreamSpec{{Protocol: "ss", Password: `{"secret":"sample","cipher":"dummy"}`}, {Protocol: "trojan", Password: `{"secret":"sample","tls":false}`}, {Protocol: "vless", Password: `{"secret":"sample","wsHost":"bad\r\nhost"}`}} {
		if _, err := options(opt); err == nil {
			t.Fatal("invalid transport accepted")
		}
	}
}

func TestMeasurementFailureCategories(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errExitMismatch, "inconsistent_exit"}, {errNoConsensus, "no_consensus"},
		{errFirstHopFailed, "first_hop_failed"}, {errFinalHopFailed, "final_hop_failed"},
		{errResolveNode, "resolve_node"}, {context.DeadlineExceeded, "timeout"},
		{fmt.Errorf("private endpoint"), "probe_failed"},
	} {
		if got := measurementCode(fmt.Errorf("private details: %w", tc.err)); got != tc.want {
			t.Fatalf("unexpected category %q", got)
		}
	}
}

func TestRealityTransportRequiresCompleteOptions(t *testing.T) {
	const good = `{"secret":"00000000-0000-4000-a000-000000000001","tls":true,"sni":"site.example","flow":"xtls-rprx-vision","reality":{"publicKey":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"01","fingerprint":"chrome"}}`
	h := UpstreamSpec{Protocol: "vless", Password: good}
	if _, err := options(h); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"tls":true`, `"tls":true,"ws":true`, 1),
		strings.Replace(good, `"tls":true`, `"tls":false`, 1),
		strings.Replace(good, `"shortId":"01"`, `"shortId":"0"`, 1),
		strings.Replace(good, `"shortId":"01"`, `"shortId":"0123456789abcdef00"`, 1),
		strings.Replace(good, `site.example`, `127.0.0.1`, 1),
		strings.Replace(good, `CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`, ``, 1),
	} {
		h.Password = bad
		if _, err := options(h); err == nil {
			t.Fatal("accepted incompatible REALITY config")
		}
	}
	h.Protocol = "trojan"
	h.Password = good
	if _, err := options(h); err == nil {
		t.Fatal("ignored reality on unsupported protocol")
	}
}

func TestChainedProxyAuthCategory(t *testing.T) {
	for _, status := range []int{401, 407} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			defer b.Close()
			req, err := http.ReadRequest(bufio.NewReader(b))
			if err != nil || req.Method != "CONNECT" || req.Header.Get("Proxy-Authorization") != "Basic dTpw" {
				return
			}
			io.WriteString(b, fmt.Sprintf("HTTP/1.1 %d Auth required\r\nContent-Length: 0\r\n\r\n", status))
		}()
		err := httpConnectHandshake(a, UpstreamSpec{Username: "u", Password: "p"}, "site.example", 443)
		a.Close()
		if !errors.Is(err, errProxyAuthFail) {
			t.Fatal("missed authentication failure")
		}
	}
}
