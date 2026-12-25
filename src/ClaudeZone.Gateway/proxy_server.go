package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProxyServer struct {
	listener net.Listener
	dialer   *RouteDialer
	tracker  *FlowTracker
	wg       sync.WaitGroup
}

func StartProxyServer(listenPort int, dialer *RouteDialer, tracker *FlowTracker) (*ProxyServer, error) {
	lc := net.ListenConfig{
		Control: controlExclusiveLoopback,
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return nil, err
	}
	s := &ProxyServer{
		listener: ln,
		dialer:   dialer,
		tracker:  tracker,
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *ProxyServer) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *ProxyServer) Close() {
	_ = s.listener.Close()
	s.tracker.Trip("gateway_shutdown")
	s.wg.Wait()
}

func (s *ProxyServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleClient(conn)
	}
}

func (s *ProxyServer) handleClient(client net.Conn) {
	defer client.Close()

	epoch, flowCtx, ok := s.tracker.AllowForwarding()
	if !ok {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nClaude Zone gateway blocked (unverified or tripped).\r\n")
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		s.handleConnect(flowCtx, epoch, client, br, req.Host)
		return
	}

	// Plain HTTP proxy request (for clients using HTTP_PROXY without TLS)
	s.handlePlainHttp(flowCtx, epoch, client, req)
}

func (s *ProxyServer) handleConnect(ctx context.Context, epoch uint64, client net.Conn, br *bufio.Reader, hostPort string) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}

	if !s.tracker.Register(epoch, client) {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
		return
	}
	defer s.tracker.Unregister(client)

	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	upstream, err := s.dialer.DialThroughRoute(dialCtx, host, uint16(p))
	cancel()
	if err != nil {
		status := "502 Bad Gateway"
		if errors.Is(err, errForbiddenDest) {
			status = "403 Forbidden"
		}
		_, _ = io.WriteString(client, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()

	if !s.tracker.Register(epoch, upstream) {
		return
	}
	defer s.tracker.Unregister(upstream)

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Drain any bytes buffered ahead in bufio.Reader before raw bidirectional copy
	if buffered := br.Buffered(); buffered > 0 {
		if _, err := io.CopyN(upstream, br, int64(buffered)); err != nil {
			return
		}
	}

	var pipeWg sync.WaitGroup
	pipeWg.Add(2)
	go func() {
		defer pipeWg.Done()
		_, _ = io.Copy(upstream, client)
		_ = upstream.Close()
	}()
	go func() {
		defer pipeWg.Done()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}()
	pipeWg.Wait()
}

func (s *ProxyServer) handlePlainHttp(ctx context.Context, epoch uint64, client net.Conn, req *http.Request) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "http") || req.URL.Host == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	host := req.URL.Hostname()
	portStr := req.URL.Port()
	port := uint16(80)
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		port = uint16(p)
	}

	if !s.tracker.Register(epoch, client) {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
		return
	}
	defer s.tracker.Unregister(client)

	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	upstream, err := s.dialer.DialThroughRoute(dialCtx, host, port)
	cancel()
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()

	if !s.tracker.Register(epoch, upstream) {
		return
	}
	defer s.tracker.Unregister(upstream)

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if err := req.Write(upstream); err != nil {
		return
	}
	_, _ = io.Copy(client, upstream)
}
