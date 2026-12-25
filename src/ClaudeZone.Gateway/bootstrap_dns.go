package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	errBootstrapDnsFailed = errors.New("bootstrap_dns_failed")
	errBootstrapFakeIP    = errors.New("bootstrap_dns_fake_ip_detected")
)

// ResolveFirstHopIPv4 resolves ONLY the first-hop proxy hostname over PhysicalIfIndex (CZ-13):
// - Validates echoed Question name/QTYPE/QCLASS, handles TC=1 truncation via TCP/53 fallback,
//   verifies Answer RR owner matches query or followed CNAME chain, checks TTL > 0;
// - STICKY Fake-IP detection: if ANY upstream DNS returns 198.18.0.0/15, IMMEDIATELY fails closed
//   and NEVER lets a later server mask the Fake-IP poisoning!
func ResolveFirstHopIPv4(
	ctx context.Context,
	host string,
	physicalIfIndex uint32,
	dnsServers []string,
	allowLocalTest bool,
) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if isFakeIP(ip) {
			return nil, errBootstrapFakeIP
		}
		if !allowLocalTest && !isPublicIPv4(ip) {
			return nil, errBootstrapDnsFailed
		}
		return []netip.Addr{ip}, nil
	}

	if !allowLocalTest && physicalIfIndex == 0 {
		return nil, errors.New("physical_if_index_required")
	}

	var lastErr error = errBootstrapDnsFailed
	for _, server := range dnsServers {
		serverAddr := server
		if !strings.Contains(serverAddr, ":") {
			serverAddr = net.JoinHostPort(serverAddr, "53")
		}
		ips, err := queryDnsAOverInterface(ctx, trimmed, serverAddr, physicalIfIndex, allowLocalTest)
		if errors.Is(err, errBootstrapFakeIP) {
			// CZ-13: Sticky Fake-IP detection — NEVER allow a subsequent server to hide DNS poisoning!
			return nil, err
		}
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return nil, lastErr
}

func queryDnsAOverInterface(
	ctx context.Context,
	domain string,
	serverAddr string,
	physicalIfIndex uint32,
	allowLocalTest bool,
) ([]netip.Addr, error) {
	txid, reqWire, err := buildDnsAQuery(domain)
	if err != nil {
		return nil, err
	}

	respWire, truncated, err := exchangeDnsUDP(ctx, serverAddr, physicalIfIndex, reqWire)
	if err != nil {
		return nil, err
	}
	if truncated {
		// RFC 1035: fall back to TCP/53 over the same physical interface when TC=1!
		respWire, err = exchangeDnsTCP(ctx, serverAddr, physicalIfIndex, reqWire)
		if err != nil {
			return nil, err
		}
	}

	rawIPs, err := parseAndVerifyDnsAResponse(txid, domain, respWire)
	if err != nil {
		return nil, err
	}

	var valid []netip.Addr
	for _, ip := range rawIPs {
		if isFakeIP(ip) {
			return nil, fmt.Errorf("%w: %s resolved to %s", errBootstrapFakeIP, domain, ip.String())
		}
		if allowLocalTest || isPublicIPv4(ip) {
			valid = append(valid, ip)
		}
	}
	if len(valid) == 0 {
		return nil, errBootstrapDnsFailed
	}
	return valid, nil
}

func exchangeDnsUDP(ctx context.Context, serverAddr string, ifIndex uint32, reqWire []byte) ([]byte, bool, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: makePhysicalInterfaceControl(ifIndex)}
	conn, err := dialer.DialContext(ctx, "udp4", serverAddr)
	if err != nil {
		return nil, false, fmt.Errorf("%w: udp dial %s: %v", errBootstrapDnsFailed, serverAddr, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(reqWire); err != nil {
		return nil, false, fmt.Errorf("%w: udp write: %v", errBootstrapDnsFailed, err)
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, false, fmt.Errorf("%w: udp read: %v", errBootstrapDnsFailed, err)
	}
	if n < 12 {
		return nil, false, errBootstrapDnsFailed
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	truncated := (flags & 0x0200) != 0
	return resp[:n], truncated, nil
}

func exchangeDnsTCP(ctx context.Context, serverAddr string, ifIndex uint32, reqWire []byte) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: makePhysicalInterfaceControl(ifIndex)}
	conn, err := dialer.DialContext(ctx, "tcp4", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: tcp dial %s: %v", errBootstrapDnsFailed, serverAddr, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	framed := make([]byte, 2+len(reqWire))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(reqWire)))
	copy(framed[2:], reqWire)
	if _, err := conn.Write(framed); err != nil {
		return nil, fmt.Errorf("%w: tcp write: %v", errBootstrapDnsFailed, err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("%w: tcp len read: %v", errBootstrapDnsFailed, err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, errBootstrapDnsFailed
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("%w: tcp read: %v", errBootstrapDnsFailed, err)
	}
	return resp, nil
}

func buildDnsAQuery(domain string) (uint16, []byte, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, nil, err
	}
	txid := binary.BigEndian.Uint16(idBytes[:])

	clean := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if clean == "" || len(clean) > 253 {
		return 0, nil, errors.New("invalid_dns_domain")
	}

	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], txid)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	for _, label := range strings.Split(clean, ".") {
		if len(label) == 0 || len(label) > 63 {
			return 0, nil, errors.New("invalid_dns_label")
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00, 0x00, 0x01, 0x00, 0x01)
	return txid, buf, nil
}

func parseAndVerifyDnsAResponse(expectedTxid uint16, expectedDomain string, msg []byte) ([]netip.Addr, error) {
	if len(msg) < 12 {
		return nil, errBootstrapDnsFailed
	}
	txid := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	if txid != expectedTxid || (flags&0x8000) == 0 || (flags&0x0200) != 0 {
		return nil, errBootstrapDnsFailed
	}
	if (flags & 0x000F) != 0 {
		return nil, fmt.Errorf("%w: rcode=%d", errBootstrapDnsFailed, flags&0x000F)
	}

	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount != 1 || anCount == 0 {
		return nil, errBootstrapDnsFailed
	}

	// Verify echoed Question strictly matches requested domain, QTYPE=A, QCLASS=IN!
	qName, offset, err := decodeDnsName(msg, 12)
	if err != nil || offset+4 > len(msg) {
		return nil, errBootstrapDnsFailed
	}
	qType := binary.BigEndian.Uint16(msg[offset : offset+2])
	qClass := binary.BigEndian.Uint16(msg[offset+2 : offset+4])
	offset += 4

	expectedNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedDomain), "."))
	if strings.ToLower(qName) != expectedNorm || qType != 1 || qClass != 1 {
		return nil, errors.New("bootstrap_dns_question_mismatch")
	}

	// Follow valid owner/CNAME chain and reject unrelated spoofed RR owners or zero-TTL anomalies
	validOwners := map[string]bool{expectedNorm: true}
	var ips []netip.Addr

	for i := 0; i < anCount; i++ {
		owner, next, err := decodeDnsName(msg, offset)
		if err != nil || next+10 > len(msg) {
			return nil, errBootstrapDnsFailed
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rrClass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return nil, errBootstrapDnsFailed
		}

		ownerNorm := strings.ToLower(owner)
		if rrClass == 1 && validOwners[ownerNorm] {
			if rrType == 5 { // CNAME
				if cname, _, cerr := decodeDnsName(msg, rdataStart); cerr == nil && cname != "" {
					validOwners[strings.ToLower(cname)] = true
				}
			} else if rrType == 1 && rdLen == 4 && ttl > 0 {
				ip := netip.AddrFrom4([4]byte{msg[rdataStart], msg[rdataStart+1], msg[rdataStart+2], msg[rdataStart+3]})
				ips = append(ips, ip)
			}
		}
		offset = rdataEnd
	}
	return ips, nil
}

func decodeDnsName(msg []byte, start int) (string, int, error) {
	var labels []string
	offset := start
	endOffset := start
	jumped := false
	jumps := 0

	for {
		if offset >= len(msg) || jumps > 16 {
			return "", 0, errBootstrapDnsFailed
		}
		length := int(msg[offset])
		if length == 0 {
			if !jumped {
				endOffset = offset + 1
			}
			break
		}
		if (length & 0xC0) == 0xC0 {
			if offset+2 > len(msg) {
				return "", 0, errBootstrapDnsFailed
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if !jumped {
				endOffset = offset + 2
				jumped = true
			}
			offset = ptr
			jumps++
			continue
		}
		if (length & 0xC0) != 0 {
			return "", 0, errBootstrapDnsFailed
		}
		offset++
		if offset+length > len(msg) {
			return "", 0, errBootstrapDnsFailed
		}
		labels = append(labels, string(msg[offset:offset+length]))
		offset += length
		if !jumped {
			endOffset = offset
		}
	}
	return strings.Join(labels, "."), endOffset, nil
}
