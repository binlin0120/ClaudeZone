package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errFirstHopFailed    = errors.New("first_hop_failed")
	errFirstHopNotPinned = errors.New("first_hop_not_pinned")
	errFinalHopFailed    = errors.New("final_hop_failed")
	errProxyAuthFail     = errors.New("proxy_auth_failed")
)

// RouteDialer establishes single-hop or strict 2-hop chained tunnels bound to PhysicalIfIndex.
// CZ-04: First-hop IPv4s are resolved ONCE via ResolveAndPinFirstHop and pinned identically to WFP!
// Business connections NEVER re-resolve DNS on every dial!
type RouteDialer struct {
	policy        GatewayPolicy
	mu            sync.RWMutex
	pinnedFirstIP []netip.Addr
}

func NewRouteDialer(p GatewayPolicy) *RouteDialer {
	d := &RouteDialer{policy: p}
	if ip, err := netip.ParseAddr(strings.TrimSpace(p.FirstHop.Host)); err == nil {
		if p.AllowLocalTestTargets || isPublicIPv4(ip) {
			d.pinnedFirstIP = []netip.Addr{ip}
		}
	}
	return d
}

// ResolveAndPinFirstHop resolves FirstHop.Host over PhysicalIfIndex ONCE and pins the approved set (CZ-04).
func (d *RouteDialer) ResolveAndPinFirstHop(ctx context.Context) ([]netip.Addr, error) {
	ips, err := ResolveFirstHopIPv4(
		ctx,
		d.policy.FirstHop.Host,
		d.policy.PhysicalIfIndex,
		d.policy.BootstrapDnsServers,
		d.policy.AllowLocalTestTargets,
	)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.pinnedFirstIP = append([]netip.Addr(nil), ips...)
	d.mu.Unlock()
	return ips, nil
}

func (d *RouteDialer) PinnedFirstHopIPs() []netip.Addr {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return append([]netip.Addr(nil), d.pinnedFirstIP...)
}

func (d *RouteDialer) DialThroughRoute(ctx context.Context, targetHost string, targetPort uint16) (net.Conn, error) {
	if err := d.validateTarget(targetHost, targetPort); err != nil {
		return nil, err
	}

	conn, err := d.dialPinnedPhysicalFirstHop(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFirstHopFailed, err)
	}

	open := func(hop UpstreamSpec, host string, port uint16, failure error) error {
		tunnel, err := openTunnel(ctx, conn, hop, host, port)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("%w: %w", failure, err)
		}
		conn = tunnel
		return nil
	}
	if last := d.policy.FinalHop; last != nil {
		if err := d.validateTarget(last.Host, last.Port); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if err := open(d.policy.FirstHop, last.Host, last.Port, errFirstHopFailed); err != nil {
			return nil, err
		}
		if err := open(*last, targetHost, targetPort, errFinalHopFailed); err != nil {
			return nil, err
		}
	} else if err := open(d.policy.FirstHop, targetHost, targetPort, errFirstHopFailed); err != nil {
		return nil, err
	}
	return conn, nil
}

func (d *RouteDialer) validateTarget(host string, port uint16) error {
	if host == "" || port == 0 || strings.ContainsAny(host, " \r\n\t\x00") {
		return errForbiddenDest
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isFakeIP(ip) {
			return errForbiddenDest
		}
		if !d.policy.AllowLocalTestTargets && !isPublicIPv4(ip) {
			return errForbiddenDest
		}
	}
	return nil
}

func (d *RouteDialer) dialPinnedPhysicalFirstHop(ctx context.Context) (net.Conn, error) {
	ips := d.PinnedFirstHopIPs()
	if len(ips) == 0 {
		return nil, errFirstHopNotPinned
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 15 * time.Second,
		Control:   makePhysicalInterfaceControl(d.policy.PhysicalIfIndex),
	}

	var conn net.Conn
	var dialErr error
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(d.policy.FirstHop.Port)))
		conn, dialErr = dialer.DialContext(ctx, "tcp4", addr)
		if dialErr == nil {
			break
		}
	}
	if dialErr != nil {
		return nil, dialErr
	}

	return conn, nil
}

func handshakeProxyTunnel(ctx context.Context, conn net.Conn, hop UpstreamSpec, dstHost string, dstPort uint16) error {
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	switch strings.ToLower(hop.Protocol) {
	case "http", "https":
		return httpConnectHandshake(conn, hop, dstHost, dstPort)
	case "socks5":
		return socks5Handshake(conn, hop, dstHost, dstPort)
	default:
		return errors.New("unsupported_protocol")
	}
}

func httpConnectHandshake(conn net.Conn, hop UpstreamSpec, dstHost string, dstPort uint16) error {
	target := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(target)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(target)
	b.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if hop.Username != "" || hop.Password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(hop.Username + ":" + hop.Password))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(cred)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")

	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusProxyAuthRequired || resp.StatusCode == http.StatusUnauthorized {
		return errProxyAuthFail
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("connect_status_%d", resp.StatusCode)
	}
	return nil
}

func socks5Handshake(conn net.Conn, hop UpstreamSpec, dstHost string, dstPort uint16) error {
	useAuth := hop.Username != "" || hop.Password != ""
	if useAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return err
	}
	if methodResp[0] != 0x05 {
		return errors.New("socks5_bad_version")
	}
	switch methodResp[1] {
	case 0x00:
	case 0x02:
		if !useAuth || len(hop.Username) > 255 || len(hop.Password) > 255 {
			return errProxyAuthFail
		}
		authReq := make([]byte, 0, 3+len(hop.Username)+len(hop.Password))
		authReq = append(authReq, 0x01, byte(len(hop.Username)))
		authReq = append(authReq, hop.Username...)
		authReq = append(authReq, byte(len(hop.Password)))
		authReq = append(authReq, hop.Password...)
		if _, err := conn.Write(authReq); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return errProxyAuthFail
		}
	default:
		return errProxyAuthFail
	}

	req := make([]byte, 0, 7+len(dstHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(dstHost); err == nil && ip.Is4() {
		a4 := ip.As4()
		req = append(req, 0x01, a4[0], a4[1], a4[2], a4[3])
	} else {
		if len(dstHost) > 255 {
			return errors.New("socks5_domain_too_long")
		}
		req = append(req, 0x03, byte(len(dstHost)))
		req = append(req, dstHost...)
	}
	req = binary.BigEndian.AppendUint16(req, dstPort)
	if _, err := conn.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5_connect_rep_0x%02x", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return err
		}
		skipLen = int(dlen[0]) + 2
	default:
		return errors.New("socks5_bad_atyp")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		return err
	}
	return nil
}
