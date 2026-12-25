package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	mihomotls "github.com/metacubex/mihomo/component/tls"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	ss "github.com/shadowsocks/go-shadowsocks2/core"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	"golang.org/x/net/websocket"
)

type realityOptions struct {
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	Fingerprint string `json:"fingerprint"`
}

func (r realityOptions) config() (*mihomotls.RealityConfig, mihomotls.UClientHelloID, error) {
	var fp mihomotls.UClientHelloID
	bad := errors.New("invalid_reality_options")
	key, err := base64.RawURLEncoding.Strict().DecodeString(r.PublicKey)
	if err != nil || len(key) != 32 || len(r.PublicKey) != 43 || bytes.Equal(key, make([]byte, 32)) {
		return nil, fp, bad
	}
	pub, err := ecdh.X25519().NewPublicKey(key)
	if err != nil || len(r.ShortID) > 16 {
		return nil, fp, bad
	}
	cfg := &mihomotls.RealityConfig{PublicKey: pub}
	if _, err = hex.Decode(cfg.ShortID[:], []byte(r.ShortID)); err != nil {
		return nil, fp, bad
	}
	switch r.Fingerprint {
	case "chrome", "firefox", "safari", "ios", "edge", "random", "chrome120", "firefox120", "safari16":
	default:
		return nil, fp, bad
	}
	fp, ok := mihomotls.GetFingerprint(r.Fingerprint)
	if !ok {
		return nil, fp, bad
	}
	return cfg, fp, nil
}

type transportOptions struct {
	Reality *realityOptions `json:"reality,omitempty"`
	Secret  string          `json:"secret"`
	Cipher  string          `json:"cipher"`
	TLS     bool            `json:"tls"`
	SNI     string          `json:"sni"`
	WS      bool            `json:"ws"`
	WSHost  string          `json:"wsHost"`
	Path    string          `json:"path"`
	Flow    string          `json:"flow"`
	Aid     int             `json:"aid"`
}

func options(h UpstreamSpec) (transportOptions, error) {
	var o transportOptions
	bad := errors.New("unsupported_node_options")
	if len(h.Password) > 4096 || decodeStrictJSON([]byte(h.Password), &o) != nil || o.Secret == "" || strings.ContainsAny(o.WSHost+o.SNI, "\r\n\t /?#@\\") || strings.ContainsAny(o.Path, "\r\n") || o.Aid < 0 || o.Aid > 256 {
		return o, bad
	}
	if o.Reality != nil {
		if !strings.EqualFold(h.Protocol, "vless") || o.WS || !o.TLS || o.SNI == "" || net.ParseIP(o.SNI) != nil || strings.ContainsAny(o.SNI, "\x00:") {
			return o, bad
		}
		if _, _, err := o.Reality.config(); err != nil {
			return o, bad
		}
	}
	switch strings.ToLower(h.Protocol) {
	case "ss":
		if o.WS || o.TLS || (o.Cipher != "aes-128-gcm" && o.Cipher != "aes-256-gcm" && o.Cipher != "chacha20-ietf-poly1305") {
			return o, bad
		}
	case "trojan":
		if !o.TLS {
			return o, bad
		}
	case "vless":
		if o.Flow != "" && (!o.TLS || o.WS || o.Flow != "xtls-rprx-vision") {
			return o, bad
		}
	case "vmess":
		if o.Cipher != "auto" && o.Cipher != "aes-128-gcm" && o.Cipher != "chacha20-poly1305" {
			return o, bad
		}
	default:
		return o, bad
	}
	return o, nil
}

// Only wrap the caller's pinned socket: transports never dial, resolve, or retry directly.
func openTunnel(ctx context.Context, c net.Conn, h UpstreamSpec, host string, port uint16) (net.Conn, error) {
	proto := strings.ToLower(h.Protocol)
	var o transportOptions
	switch proto {
	case "http", "socks5":
		return c, handshakeProxyTunnel(ctx, c, h, host, port)
	case "https":
		o.TLS = true
		o.SNI = h.Host
	default:
		var err error
		o, err = options(h)
		if err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	defer c.SetDeadline(time.Time{})
	if o.Reality != nil {
		cfg, fp, err := o.Reality.config()
		if err != nil {
			return nil, err
		}
		secured, err := mihomotls.GetRealityConn(ctx, c, fp, o.SNI, cfg)
		if err != nil {
			return nil, errors.New("upstream_reality_failed")
		}
		c = secured
	} else if o.TLS {
		if o.SNI == "" {
			o.SNI = h.Host
		}
		tc := tls.Client(c, &tls.Config{ServerName: o.SNI, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, errors.New("upstream_tls_failed")
		}
		c = tc
	}
	if proto == "https" {
		return c, handshakeProxyTunnel(ctx, c, h, host, port)
	}
	if o.WS {
		if o.WSHost == "" {
			o.WSHost = h.Host
		}
		if !strings.HasPrefix(o.Path, "/") {
			o.Path = "/" + o.Path
		}
		scheme, origin := "ws://", "http://"
		if o.TLS {
			scheme, origin = "wss://", "https://"
		}
		cfg, err := websocket.NewConfig(scheme+o.WSHost+o.Path, origin+o.WSHost)
		if err != nil {
			return nil, errors.New("invalid_ws_endpoint")
		}
		ws, err := websocket.NewClient(cfg, c)
		if err != nil {
			return nil, errors.New("ws_handshake_failed")
		}
		ws.PayloadType = websocket.BinaryFrame
		c = ws
	}
	dest := M.ParseSocksaddrHostPort(host, port)
	switch proto {
	case "vless":
		client, err := vless.NewClient(o.Secret, o.Flow, logger.NOP())
		if err != nil {
			return nil, errors.New("invalid_vless")
		}
		return client.DialConn(c, dest)
	case "vmess":
		client, err := vmess.NewClient(o.Secret, o.Cipher, o.Aid)
		if err != nil {
			return nil, errors.New("invalid_vmess")
		}
		return client.DialConn(c, dest)
	}
	addr := socks.ParseAddr(net.JoinHostPort(host, strconv.Itoa(int(port))))
	if addr == nil {
		return nil, errForbiddenDest
	}
	switch proto {
	case "ss":
		cipher, err := ss.PickCipher(o.Cipher, nil, o.Secret)
		if err != nil {
			return nil, errors.New("invalid_ss")
		}
		c = cipher.StreamConn(c)
		_, err = c.Write(addr)
		return c, err
	case "trojan":
		header := fmt.Appendf(nil, "%x\r\n\x01", sha256.Sum224([]byte(o.Secret)))
		header = append(header, addr...)
		_, err := c.Write(append(header, '\r', '\n'))
		return c, err
	}
	return nil, errors.New("unsupported_protocol")
}
