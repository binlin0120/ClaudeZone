package main

import (
	"context"
	"testing"
	"time"
)

func TestRegionMetadata(t *testing.T) {
	for _, s := range []string{`{"ip":"1.1.1.1","country_code":"kr","timezone":{"id":"Asia/Seoul"}}`, `{"ip":"1.1.1.1","country":"KR","timezone":"Asia/Seoul"}`, `{"ip":"1.1.1.1","country_code":"KR","time_zone":"Asia/Seoul"}`} {
		if v := parseRegion([]byte(s), "1.1.1.1"); v == nil || v.Country != "KR" || v.Zone != "Asia/Seoul" {
			t.Fatal("region schema")
		}
	}
	for _, s := range []string{`{"ip":"8.8.8.8","country":"KR","timezone":"Asia/Seoul"}`, `{"ip":"1.1.1.1","country":"JP","timezone":"Etc/GMT-9"}`, `{"ip":"1.1.1.1","country":"JP","timezone":"../Tokyo"}`, `{"ip":"1.1.1.1","success":false,"country":"JP","timezone":"Asia/Tokyo"}`, `{}`} {
		if parseRegion([]byte(s), "1.1.1.1") != nil {
			t.Fatal("invalid region accepted")
		}
	}
}

func TestRegionFallback(t *testing.T) {
	cancelled := make(chan struct{})
	started := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := firstRegion(ctx, 3, time.Millisecond, func(req context.Context, index int) *exitRegion {
		switch index {
		case 0:
			close(started)
			<-req.Done()
			close(cancelled)
		case 2:
			<-started
			return &exitRegion{"1.1.1.1", "JP", "Asia/Tokyo"}
		}
		return nil
	})
	if sample := <-result; sample == nil || sample.Zone != "Asia/Tokyo" {
		t.Fatal("slow primary blocked fallback")
	}
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("losing request was not cancelled")
	}
	cancel()
	if <-firstRegion(ctx, 3, time.Second, func(context.Context, int) *exitRegion { return nil }) != nil {
		t.Fatal("cancelled lookup")
	}
}
