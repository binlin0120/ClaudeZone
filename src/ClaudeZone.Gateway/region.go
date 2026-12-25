package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Metadata is advisory, never an extra vote for connectivity or exit consensus.
type exitRegion struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	Zone    string `json:"zone"`
}

func parseRegion(body []byte, expected string) *exitRegion {
	var r struct {
		IP      string          `json:"ip"`
		Success *bool           `json:"success"`
		Code    string          `json:"country_code"`
		Country string          `json:"country"`
		Zone    json.RawMessage `json:"timezone"`
		Alt     json.RawMessage `json:"time_zone"`
	}
	if json.Unmarshal(body, &r) != nil || r.IP != expected || expected == "" || (r.Success != nil && !*r.Success) {
		return nil
	}
	if r.Code == "" {
		r.Code = r.Country
	}
	code := strings.ToUpper(r.Code)
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return nil
	}
	if len(r.Zone) == 0 {
		r.Zone = r.Alt
	}
	var zone string
	if json.Unmarshal(r.Zone, &zone) != nil {
		var nested struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(r.Zone, &nested) != nil {
			return nil
		}
		zone = nested.ID
	}
	if len(zone) > 70 || !strings.Contains(zone, "/") || strings.HasPrefix(zone, "Etc/") || strings.Contains(zone, "..") {
		return nil
	}
	for _, c := range zone {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_+-", c)) {
			return nil
		}
	}
	return &exitRegion{expected, code, zone}
}

// Stagger fallbacks while the independent exit probes run. Each request can
// use the remaining shared budget; the first valid reply cancels its siblings.
func lookupRegion(ctx context.Context, d *RouteDialer, expected string) <-chan *exitRegion {
	endpoints := []string{"https://api.ip.sb/geoip", "https://ipwho.is/", "https://ipinfo.io/json"}
	return firstRegion(ctx, len(endpoints), 900*time.Millisecond, func(req context.Context, index int) *exitRegion {
		body, _, err := probeBody(req, endpoints[index], d)
		if err != nil {
			return nil
		}
		return parseRegion(body, expected)
	})
}

func firstRegion(ctx context.Context, count int, stagger time.Duration, fetch func(context.Context, int) *exitRegion) <-chan *exitRegion {
	out := make(chan *exitRegion, 1)
	go func() {
		defer close(out)
		budget, cancel := context.WithTimeout(ctx, 7500*time.Millisecond)
		defer cancel()
		replies := make(chan *exitRegion, count)
		for i := 0; i < count; i++ {
			go func(index int) {
				timer := time.NewTimer(time.Duration(index) * stagger)
				defer timer.Stop()
				select {
				case <-budget.Done():
					return
				case <-timer.C:
				}
				replies <- fetch(budget, index)
			}(i)
		}
		for i := 0; i < count; i++ {
			select {
			case <-budget.Done():
				return
			case sample := <-replies:
				if sample != nil && budget.Err() == nil {
					out <- sample
					return
				}
			}
		}
	}()
	return out
}
