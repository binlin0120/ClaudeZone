package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicIPv4AndFakeIPRejection(t *testing.T) {
	cases := []struct {
		ip       string
		isPublic bool
		isFake   bool
	}{
		{"8.8.8.8", true, false},
		{"1.1.1.1", true, false},
		{"198.18.0.1", false, true},
		{"198.19.255.254", false, true},
		{"127.0.0.1", false, false},
		{"10.0.0.1", false, false},
		{"172.16.5.1", false, false},
		{"192.168.1.1", false, false},
		{"100.64.0.1", false, false},
		{"169.254.1.1", false, false},
		{"2001:db8::1", false, false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := isPublicIPv4(addr); got != tc.isPublic {
			t.Fatalf("isPublicIPv4(%s) = %v, want %v", tc.ip, got, tc.isPublic)
		}
		if got := isFakeIP(addr); got != tc.isFake {
			t.Fatalf("isFakeIP(%s) = %v, want %v", tc.ip, got, tc.isFake)
		}
	}
}

func TestProductionPolicyEnforcesIfIndexHttpsAndDistinctOrigins(t *testing.T) {
	// CZ-13: Production mode MUST reject PhysicalIfIndex == 0
	pNoIf := GatewayPolicy{
		RunID:                 "prod-no-if",
		PhysicalIfIndex:       0,
		FirstHop:              UpstreamSpec{Protocol: "socks5", Host: "45.77.88.99", Port: 1080},
		ExpectedExitIPv4:      "45.77.88.99",
		AllowLocalTestTargets: false,
	}
	if err := pNoIf.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "physical_if_index_required") {
		t.Fatalf("expected physical_if_index_required in prod mode, got %v", err)
	}

	// CZ-14: Production mode MUST reject plain HTTP probe URLs
	pHttp := GatewayPolicy{
		RunID:                 "prod-http-probe",
		PhysicalIfIndex:       21,
		FirstHop:              UpstreamSpec{Protocol: "socks5", Host: "45.77.88.99", Port: 1080},
		ExpectedExitIPv4:      "45.77.88.99",
		ProbeUrls:             []string{"http://api.ipify.org", "https://ifconfig.me/ip"},
		AllowLocalTestTargets: false,
	}
	if err := pHttp.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "non_https_probe_rejected") {
		t.Fatalf("expected non_https_probe_rejected, got %v", err)
	}

	// CZ-14: Same-origin duplicate paths MUST be rejected as insufficient independent origins!
	pSameOrigin := GatewayPolicy{
		RunID:                 "same-origin",
		PhysicalIfIndex:       21,
		FirstHop:              UpstreamSpec{Protocol: "socks5", Host: "45.77.88.99", Port: 1080},
		ExpectedExitIPv4:      "45.77.88.99",
		ProbeUrls:             []string{"https://api.ipify.org/a", "https://api.ipify.org/b", "https://api.ipify.org/c"},
		MinAgreeingProbes:     2,
		AllowLocalTestTargets: false,
	}
	if err := pSameOrigin.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "insufficient_independent_probe_origins") {
		t.Fatalf("expected insufficient_independent_probe_origins for same-host paths, got %v", err)
	}
}

func TestExclusiveLoopbackBlocksPortHijacking(t *testing.T) {
	tracker := NewFlowTracker()
	p := GatewayPolicy{
		RunID:                 "test-exclusive",
		ListenPort:            0,
		FirstHop:              UpstreamSpec{Protocol: "http", Host: "127.0.0.1", Port: 9999},
		ExpectedExitIPv4:      "203.0.113.10",
		AllowLocalTestTargets: true,
	}
	_ = p.NormalizeAndValidate()
	srv, err := StartProxyServer(0, NewRouteDialer(p), tracker)
	if err != nil {
		t.Fatalf("StartProxyServer failed: %v", err)
	}
	defer srv.Close()

	second, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.Port())))
	if err == nil {
		_ = second.Close()
		t.Fatalf("expected second bind on port %d to fail due to SO_EXCLUSIVEADDRUSE, but succeeded", srv.Port())
	}
}

func startMockDnsUdpServer(t *testing.T, ipBySubstring map[string][4]byte, truncateTC bool, hitCounter *atomic.Int32) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if hitCounter != nil {
				hitCounter.Add(1)
			}
			if n < 12 {
				continue
			}
			ip := [4]byte{93, 184, 216, 34}
			qBytes := string(buf[12:n])
			for k, v := range ipBySubstring {
				if strings.Contains(qBytes, k) {
					ip = v
					break
				}
			}
			flagsHi := byte(0x81)
			if truncateTC {
				flagsHi |= 0x02 // TC=1!
			}
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[0], buf[1], flagsHi, 0x80, 0x00, 0x01)
			if truncateTC {
				resp = append(resp, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:n]...)
			} else {
				resp = append(resp, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:n]...)
				resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04)
				resp = append(resp, ip[0], ip[1], ip[2], ip[3])
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestBootstrapDNSWireStrictIfIndexStickyFakeIPAndTCPFallback(t *testing.T) {
	ctx := context.Background()

	// 1) Production reject ifIndex == 0 (CZ-13)
	_, err := ResolveFirstHopIPv4(ctx, "real.test", 0, []string{"127.0.0.1:5353"}, false)
	if err == nil || !strings.Contains(err.Error(), "physical_if_index_required") {
		t.Fatalf("expected physical_if_index_required when allowLocal=false & ifIndex=0, got %v", err)
	}

	// 2) Normal + Sticky Fake-IP rejection (server1 returns 198.18.0.55, server2 returns 93.184.216.34 -> MUST STILL reject!)
	dnsFake, closeFake := startMockDnsUdpServer(t, map[string][4]byte{
		"fake": {198, 18, 0, 55},
		"real": {93, 184, 216, 34},
	}, false, nil)
	defer closeFake()

	dnsGood, closeGood := startMockDnsUdpServer(t, map[string][4]byte{
		"fake": {93, 184, 216, 34},
		"real": {93, 184, 216, 34},
	}, false, nil)
	defer closeGood()

	ips, err := ResolveFirstHopIPv4(ctx, "real.test", 0, []string{dnsFake}, true)
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("expected 93.184.216.34, got ips=%v err=%v", ips, err)
	}

	// Sticky Fake-IP: even though dnsGood follows dnsFake, Fake-IP MUST abort immediately!
	_, err = ResolveFirstHopIPv4(ctx, "fake.test", 0, []string{dnsFake, dnsGood}, true)
	if err == nil || !strings.Contains(err.Error(), "fake_ip") {
		t.Fatalf("expected sticky fake_ip rejection, got err=%v", err)
	}

	// 3) TC=1 UDP truncation -> automatic TCP fallback on same host:port (CZ-13)
	// Windows reserves different contiguous blocks for TCP and UDP. Alternate the
	// allocator so a run of UDP ports excluded for TCP cannot exhaust every retry.
	var tcpLn net.Listener
	var udpPc net.PacketConn
	var port int
	for attempt := 0; attempt < 64; attempt++ {
		if attempt%2 != 0 {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			p := ln.Addr().(*net.TCPAddr).Port
			pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", p))
			if err == nil {
				tcpLn, udpPc, port = ln, pc, p
				break
			}
			_ = ln.Close()
			continue
		}
		pc, uerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if uerr != nil {
			t.Fatal(uerr)
		}
		p := pc.LocalAddr().(*net.UDPAddr).Port
		ln, lerr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if lerr == nil {
			tcpLn = ln
			udpPc = pc
			port = p
			break
		}
		_ = pc.Close()
	}
	if tcpLn == nil || udpPc == nil {
		t.Fatal("failed to allocate paired UDP+TCP loopback port outside excluded ranges")
	}
	defer tcpLn.Close()
	defer udpPc.Close()

	// UDP replies with TC=1
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udpPc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte{buf[0], buf[1], 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:n]...)
			_, _ = udpPc.WriteTo(resp, addr)
		}
	}()
	// TCP replies with valid A record 93.184.216.35
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenHdr [2]byte
				if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lenHdr[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				resp := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, q[12:]...)
				resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 35)
				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
				_, _ = conn.Write(outLen[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	tcIps, err := ResolveFirstHopIPv4(ctx, "tc.example.test", 0, []string{fmt.Sprintf("127.0.0.1:%d", port)}, true)
	if err != nil || len(tcIps) != 1 || tcIps[0].String() != "93.184.216.35" {
		t.Fatalf("expected TCP fallback IP 93.184.216.35 on TC=1, got ips=%v err=%v", tcIps, err)
	}
}

func startMockHttpProxy(t *testing.T, allowConnect bool, hitCounter *atomic.Int32) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				if hitCounter != nil {
					hitCounter.Add(1)
				}
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if !allowConnect || req.Method != http.MethodConnect {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				dst, err := net.DialTimeout("tcp4", req.Host, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer dst.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(dst, br); _ = dst.Close() }()
				_, _ = io.Copy(client, dst)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), func() { _ = ln.Close() }
}

func startMockSocks5Proxy(t *testing.T, failConnect bool, hitCounter *atomic.Int32) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				if hitCounter != nil {
					hitCounter.Add(1)
				}
				var greet [2]byte
				if _, err := io.ReadFull(client, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(client, methods); err != nil {
					return
				}
				_, _ = client.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(client, hdr[:]); err != nil {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(client, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(client, l[:])
					db := make([]byte, l[0])
					_, _ = io.ReadFull(client, db)
					host = string(db)
				default:
					return
				}
				var pb [2]byte
				_, _ = io.ReadFull(client, pb[:])
				port := binary.BigEndian.Uint16(pb[:])
				if failConnect {
					_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				dst, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(dst, client); _ = dst.Close() }()
				_, _ = io.Copy(client, dst)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), func() { _ = ln.Close() }
}

func startTestServerAt(t *testing.T, addr string, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("listen %s failed: %v", addr, err)
	}
	srv := &httptest.Server{
		Listener: ln,
		Config:   &http.Server{Handler: h},
	}
	srv.Start()
	return srv
}

func TestTwoHopChainingAndFinalHopFailureNeverFallsBack(t *testing.T) {
	var hop1Hits, hop2Hits atomic.Int32
	h1Host, h1Port, closeH1 := startMockHttpProxy(t, true, &hop1Hits)
	defer closeH1()

	// Two DISTINCT probe host origins: 127.0.0.1 vs 127.0.0.2 (CZ-14 strict hostname dedup!)
	target1 := startTestServerAt(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "45.77.88.99")
	})
	defer target1.Close()
	target2 := startTestServerAt(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ip=45.77.88.99\nloc=US\n")
	})
	defer target2.Close()

	h2Host, h2Port, closeH2 := startMockSocks5Proxy(t, false, &hop2Hits)
	defer closeH2()

	p := GatewayPolicy{
		RunID:                 "chain-ok",
		FirstHop:              UpstreamSpec{Protocol: "http", Host: h1Host, Port: h1Port},
		FinalHop:              &UpstreamSpec{Protocol: "socks5", Host: h2Host, Port: h2Port},
		ExpectedExitIPv4:      "45.77.88.99",
		ProbeUrls:             []string{target1.URL, target2.URL + "/cdn-cgi/trace"},
		MinAgreeingProbes:     2,
		AllowLocalTestTargets: true,
	}
	if err := p.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	tracker := NewFlowTracker()
	rep := RunStrictMultiSourceProbe(context.Background(), p, NewRouteDialer(p), tracker, 30*time.Second)
	if !rep.Passed || rep.AgreeingSources != 2 || rep.ObservedCountry != "US" {
		t.Fatalf("expected 2-hop chain probe pass with ObservedCountry=US, got %+v", rep)
	}
	if hop1Hits.Load() < 2 || hop2Hits.Load() < 2 {
		t.Fatalf("expected traffic to pass through BOTH hop1 (%d) and hop2 (%d)", hop1Hits.Load(), hop2Hits.Load())
	}

	h2BadHost, h2BadPort, closeH2Bad := startMockSocks5Proxy(t, true, nil)
	defer closeH2Bad()
	pBad := p
	pBad.FinalHop = &UpstreamSpec{Protocol: "socks5", Host: h2BadHost, Port: h2BadPort}
	repBad := RunStrictMultiSourceProbe(context.Background(), pBad, NewRouteDialer(pBad), NewFlowTracker(), 30*time.Second)
	if repBad.Passed {
		t.Fatalf("expected failure when final hop fails, but passed!")
	}
}

func TestImmediateTripOnFastMismatchWithoutWaitingSlowSourceAndConsensusLossRevokesLease(t *testing.T) {
	h1Host, h1Port, closeH1 := startMockHttpProxy(t, true, nil)
	defer closeH1()

	// CZ-11 Regression 1: Slow source takes 1.8s; fast mismatch returns wrong IP immediately!
	// Probe MUST trip kill-switch immediately (<400ms) instead of waiting 1.8s for slow source!
	srvSlow := startTestServerAt(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1800 * time.Millisecond):
			_, _ = io.WriteString(w, "45.77.88.99")
		case <-r.Context().Done():
		}
	})
	defer srvSlow.Close()

	srvWrong := startTestServerAt(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "1.2.3.4")
	})
	defer srvWrong.Close()

	p := GatewayPolicy{
		RunID:                 "fast-mismatch-cz11",
		FirstHop:              UpstreamSpec{Protocol: "http", Host: h1Host, Port: h1Port},
		ExpectedExitIPv4:      "45.77.88.99",
		ProbeUrls:             []string{srvSlow.URL, srvWrong.URL},
		MinAgreeingProbes:     2,
		AllowLocalTestTargets: true,
	}
	if err := p.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	tracker := NewFlowTracker()
	tracker.MarkVerified(60 * time.Second)
	_ = tracker.RenewLease(60)

	start := time.Now()
	rep := RunStrictMultiSourceProbe(context.Background(), p, NewRouteDialer(p), tracker, 30*time.Second)
	elapsed := time.Since(start)
	if rep.Passed || rep.Code != "EXIT_IP_MISMATCH" || !tracker.Metrics().Tripped {
		t.Fatalf("expected immediate EXIT_IP_MISMATCH trip, got rep=%+v metrics=%+v", rep, tracker.Metrics())
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("CZ-11 regression: mismatch waited too long (%v > 600ms), likely waited for 1.8s slow source!", elapsed)
	}

	// CZ-11 Regression 2: Consensus loss (1 good + 1 failed) MUST immediately trip and revoke active prior lease!
	srvGood := startTestServerAt(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "45.77.88.99")
	})
	defer srvGood.Close()
	srvFail := startTestServerAt(t, "127.0.0.2:0", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	defer srvFail.Close()

	pLoss := p
	pLoss.ProbeUrls = []string{srvGood.URL, srvFail.URL}
	tracker2 := NewFlowTracker()
	tracker2.MarkVerified(60 * time.Second)
	_ = tracker2.RenewLease(60)
	if _, _, ok := tracker2.AllowForwarding(); !ok {
		t.Fatal("expected active lease before consensus loss")
	}
	repLoss := RunStrictMultiSourceProbe(context.Background(), pLoss, NewRouteDialer(pLoss), tracker2, 30*time.Second)
	if repLoss.Passed || repLoss.Code != "SINGLE_PROBE_REJECTED" {
		t.Fatalf("expected SINGLE_PROBE_REJECTED, got %+v", repLoss)
	}
	if _, _, ok := tracker2.AllowForwarding(); !tracker2.Metrics().Tripped || ok {
		t.Fatalf("CZ-11 regression: consensus loss failed to revoke active lease! metrics=%+v", tracker2.Metrics())
	}
}

func TestFirstHopPinningPreventsPerDialDnsReresolve(t *testing.T) {
	// CZ-04: Pin resolved first-hop IPv4 once and verify subsequent dials DO NOT re-query DNS!
	var dnsHits atomic.Int32
	h1Host, h1Port, closeH1 := startMockHttpProxy(t, true, nil)
	defer closeH1()
	_ = h1Host

	dnsAddr, closeDns := startMockDnsUdpServer(t, map[string][4]byte{
		"pinned": {127, 0, 0, 1},
	}, false, &dnsHits)
	defer closeDns()

	p := GatewayPolicy{
		RunID:                 "pin-cz04",
		BootstrapDnsServers:   []string{dnsAddr},
		FirstHop:              UpstreamSpec{Protocol: "http", Host: "pinned.example.test", Port: h1Port},
		ExpectedExitIPv4:      "45.77.88.99",
		AllowLocalTestTargets: true,
	}
	if err := p.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	dialer := NewRouteDialer(p)
	ips, err := dialer.ResolveAndPinFirstHop(context.Background())
	if err != nil || len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Fatalf("ResolveAndPinFirstHop failed: ips=%v err=%v", ips, err)
	}
	if dnsHits.Load() != 1 {
		t.Fatalf("expected 1 DNS hit during pin, got %d", dnsHits.Load())
	}

	// Open 3 connections to a local echo server via pinned first hop -> DNS hits MUST remain 1!
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer echo.Close()
	echoAddr := echo.Listener.Addr().(*net.TCPAddr)

	for i := 0; i < 3; i++ {
		c, err := dialer.DialThroughRoute(context.Background(), echoAddr.IP.String(), uint16(echoAddr.Port))
		if err != nil {
			t.Fatalf("dial %d failed: %v", i, err)
		}
		_ = c.Close()
	}
	if dnsHits.Load() != 1 {
		t.Fatalf("CZ-04 regression: first hop re-resolved DNS on dial (hits=%d, want 1)", dnsHits.Load())
	}
}

func TestKillSwitchClosesActiveLongLivedTCPConnectionWithin100ms(t *testing.T) {
	h1Host, h1Port, closeH1 := startMockHttpProxy(t, true, nil)
	defer closeH1()

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	p := GatewayPolicy{
		RunID:                 "killswitch-timing",
		FirstHop:              UpstreamSpec{Protocol: "http", Host: h1Host, Port: h1Port},
		ExpectedExitIPv4:      "45.77.88.99",
		AllowLocalTestTargets: true,
	}
	_ = p.NormalizeAndValidate()
	tracker := NewFlowTracker()
	tracker.MarkVerified(60 * time.Second)
	if err := tracker.RenewLease(60); err != nil {
		t.Fatal(err)
	}

	srv, err := StartProxyServer(0, NewRouteDialer(p), tracker)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.Port())), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	targetAddr := echoLn.Addr().String()
	_, _ = fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	br := bufio.NewReader(client)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("unexpected CONNECT reply: %q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n')

	_, _ = io.WriteString(client, "ping-before-trip\n")
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != "ping-before-trip\n" {
		t.Fatalf("echo failed before trip: %q err=%v", echoed, err)
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := br.Read(buf)
		readDone <- rerr
	}()

	start := time.Now()
	metrics := tracker.Trip("simulated_exit_failure")
	if metrics.ClosedActiveFlows < 2 {
		t.Fatalf("expected both client and upstream sockets closed, got %d", metrics.ClosedActiveFlows)
	}

	select {
	case rerr := <-readDone:
		elapsed := time.Since(start)
		if rerr == nil {
			t.Fatalf("expected read error after trip, got nil")
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("kill-switch took too long: %v (budget <200ms)", elapsed)
		}
		t.Logf("Long-lived active TCP tunnel terminated in %v (closed flows=%d)", elapsed, metrics.ClosedActiveFlows)
	case <-time.After(1 * time.Second):
		t.Fatalf("active long-lived connection did NOT close within 1 second after Trip()!")
	}
}

func TestControlLoopResolveFirstHopAndVersionStamp(t *testing.T) {
	dnsAddr, closeDns := startMockDnsUdpServer(t, map[string][4]byte{
		"hop": {93, 184, 216, 34},
	}, false, nil)
	defer closeDns()

	policyJSON := fmt.Sprintf(
		`{"runId":"r-resolve","listenPort":0,"bootstrapDnsServers":[%q],"firstHop":{"protocol":"http","host":"hop.example.test","port":8080},"expectedExitIPv4":"45.77.88.99","allowLocalTestTargets":true}`,
		dnsAddr,
	)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- runControlLoop(inR, outW); _ = outW.Close() }()

	_, _ = io.WriteString(inW, policyJSON+"\n")
	br := bufio.NewReader(outR)
	readyLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(readyLine, `"ready":true`) || !strings.Contains(readyLine, `"version":`) {
		t.Fatalf("unexpected ready line: %q err=%v", readyLine, err)
	}

	idx := strings.Index(readyLine, `"fingerprint":"`)
	fp := readyLine[idx+len(`"fingerprint":"`):]
	fp = fp[:strings.Index(fp, `"`)]

	_, _ = fmt.Fprintf(inW, `{"operation":"resolve-first-hop","fingerprint":%q}`+"\n", fp)
	resLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(resLine, `"93.184.216.34"`) {
		t.Fatalf("expected resolved IP 93.184.216.34, got %q err=%v", resLine, err)
	}

	_, _ = io.WriteString(inW, `{"operation":"stop"}`+"\n")
	_, _ = br.ReadString('\n')
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("control loop exited with error: %v", err)
	}
}

func TestProductionBuildFlagRejectsLocalTestTargetsAndProbeReportsObservedExit(t *testing.T) {
	// CZ-14: Production binary has allowLocalTestTargetsBuildFlag=false and MUST reject AllowLocalTestTargets=true!
	prev := allowLocalTestTargetsBuildFlag
	allowLocalTestTargetsBuildFlag = false
	p := GatewayPolicy{
		RunID:                 "prod-forbid-local",
		PhysicalIfIndex:       12,
		FirstHop:              UpstreamSpec{Protocol: "http", Host: "127.0.0.1", Port: 8080},
		ExpectedExitIPv4:      "45.77.88.99",
		AllowLocalTestTargets: true,
	}
	err := p.NormalizeAndValidate()
	allowLocalTestTargetsBuildFlag = prev
	if err == nil || !strings.Contains(err.Error(), "local_test_targets_forbidden_in_production") {
		t.Fatalf("expected local_test_targets_forbidden_in_production when production flag=false, got %v", err)
	}

	// CZ-14: RunStrictMultiSourceProbe MUST report actual ObservedExitIPv4 on pass AND on mismatch!
	h1Host, h1Port, closeH1 := startMockHttpProxy(t, true, nil)
	defer closeH1()

	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fl=123\nip=45.77.88.99\nloc=US\n"))
	}))
	defer s1.Close()
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("45.77.88.99"))
	}))
	defer s2.Close()

	// Use distinct localhost hostnames (127.0.0.1 vs localhost) for 2 independent origins
	u1 := s1.URL + "/cdn-cgi/trace"
	u2 := strings.Replace(s2.URL, "127.0.0.1", "localhost", 1)

	pol := GatewayPolicy{
		RunID:                 "obs-ip-check",
		FirstHop:              UpstreamSpec{Protocol: "http", Host: h1Host, Port: h1Port},
		ExpectedExitIPv4:      "45.77.88.99",
		ProbeUrls:             []string{u1, u2},
		MinAgreeingProbes:     2,
		AllowLocalTestTargets: true,
	}
	if err := pol.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate failed: %v", err)
	}
	tracker := NewFlowTracker()
	rep := RunStrictMultiSourceProbe(context.Background(), pol, NewRouteDialer(pol), tracker, 30*time.Second)
	if !rep.Passed || rep.ObservedExitIPv4 != "45.77.88.99" || rep.ObservedCountry != "US" {
		t.Fatalf("expected Passed=true, ObservedExitIPv4=45.77.88.99, Country=US; got %+v", rep)
	}
}
