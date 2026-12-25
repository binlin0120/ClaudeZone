package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"time"
)

type controlCommand struct {
	Operation   string `json:"operation"`
	Fingerprint string `json:"fingerprint"`
	Seconds     int    `json:"seconds,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func main() {
	showVersion := flag.Bool("version", false, "Print unified Claude Zone gateway version and commit")
	measure := flag.Bool("measure-exit", false, "Measure a selected route without opening a listener or granting a lease")
	announce := flag.Bool("stdio-ready", false, "Announce startup before reading the private control pipe")
	flag.Parse()
	if *announce {
		fmt.Printf("CZ/1 %s %s\n", buildVersion, buildCommit)
	}
	if *measure {
		if err := measureExit(os.Stdin, os.Stdout); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": measurementCode(err)})
			os.Exit(2)
		}
		return
	}

	if *showVersion {
		fmt.Printf("Claude Zone · Gateway v%s (commit: %s)\n", buildVersion, buildCommit)
		return
	}

	// CZ-04: Standalone self-renewing --config mode intentionally disabled!
	// Gateway MUST run strictly under parent ClaudeZone.Service control loop (stdin/stdout EOF watchdog + lease).
	if err := runControlLoop(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "gateway_stopped: %v\n", err)
		os.Exit(1)
	}
}

func runControlLoop(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 32768)
	if !scanner.Scan() {
		return errors.New("policy_missing")
	}

	var policy GatewayPolicy
	if err := decodeStrictJSON(scanner.Bytes(), &policy); err != nil {
		return err
	}
	if err := policy.NormalizeAndValidate(); err != nil {
		return err
	}

	tracker := NewFlowTracker()
	dialer := NewRouteDialer(policy)
	server, err := StartProxyServer(policy.ListenPort, dialer, tracker)
	if err != nil {
		return fmt.Errorf("bind_failed: %w", err)
	}
	defer server.Close()

	var writeMu sync.Mutex
	reply := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return json.NewEncoder(output).Encode(v)
	}

	fp := policy.Fingerprint()
	if err := reply(map[string]any{
		"ready":       true,
		"runId":       policy.RunID,
		"listenPort":  server.Port(),
		"fingerprint": fp,
		"version":     buildVersion,
		"commit":      buildCommit,
	}); err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	var nextRegion time.Time
	for scanner.Scan() {
		var cmd controlCommand
		if err := decodeStrictJSON(scanner.Bytes(), &cmd); err != nil {
			tracker.Trip("invalid_control")
			return errors.New("invalid_control")
		}
		if cmd.Operation != "stop" && cmd.Fingerprint != fp {
			tracker.Trip("fingerprint_mismatch")
			_ = reply(map[string]any{"ok": false, "code": "FINGERPRINT_MISMATCH"})
			continue
		}

		switch cmd.Operation {
		case "resolve-first-hop":
			rctx, rcancel := context.WithTimeout(ctx, 6*time.Second)
			ips, rerr := dialer.ResolveAndPinFirstHop(rctx)
			rcancel()
			if rerr != nil {
				_ = reply(map[string]any{"ok": false, "operation": "resolve-first-hop", "code": rerr.Error()})
			} else {
				strs := make([]string, 0, len(ips))
				for _, ip := range ips {
					strs = append(strs, ip.String())
				}
				_ = reply(map[string]any{"ok": true, "operation": "resolve-first-hop", "code": "OK", "firstHopIPv4s": strs})
			}

		case "probe":
			pctx, pcancel := context.WithTimeout(ctx, 12*time.Second)
			var region <-chan *exitRegion
			if !policy.AllowLocalTestTargets && time.Now().After(nextRegion) {
				region = lookupRegion(pctx, dialer, policy.ExpectedExitIPv4)
				nextRegion = time.Now().Add(time.Minute)
			}
			rep := RunStrictMultiSourceProbe(pctx, policy, dialer, tracker, 30*time.Second)
			if rep.Passed && region != nil {
				select {
				case rep.Region = <-region:
					if rep.Region != nil {
						nextRegion = time.Now().Add(4 * time.Minute)
					}
				case <-pctx.Done():
				}
			}
			pcancel()
			_ = reply(map[string]any{"ok": rep.Passed, "operation": "probe", "code": rep.Code, "probe": rep, "metrics": tracker.Metrics()})

		case "renew":
			secs := cmd.Seconds
			if secs == 0 {
				secs = 20
			}
			err := tracker.RenewLease(secs)
			code := "OK"
			if err != nil {
				code = err.Error()
			}
			_ = reply(map[string]any{"ok": err == nil, "operation": "renew", "code": code, "metrics": tracker.Metrics()})

		case "trip":
			reason := cmd.Reason
			if reason == "" {
				reason = "manual_trip"
			}
			metrics := tracker.Trip(reason)
			_ = reply(map[string]any{"ok": true, "operation": "trip", "code": "TRIPPED", "metrics": metrics})

		case "status":
			_, _, active := tracker.AllowForwarding()
			_ = reply(map[string]any{
				"ok":               true,
				"operation":        "status",
				"version":          buildVersion,
				"commit":           buildCommit,
				"forwardingActive": active,
				"listenPort":       server.Port(),
				"metrics":          tracker.Metrics(),
			})

		case "stop":
			tracker.Trip("stop")
			_ = reply(map[string]any{"ok": true, "operation": "stop", "code": "STOPPED"})
			return nil

		default:
			tracker.Trip("unknown_operation")
			_ = reply(map[string]any{"ok": false, "code": "UNKNOWN_OPERATION"})
		}
	}
	// Stdin EOF (parent service crashed/stopped) immediately triggers defer server.Close() -> Trip()!
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing_json_tokens")
	}
	return nil
}
