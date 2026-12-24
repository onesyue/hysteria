package cmd

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/client"
)

func TestRealmPortMapBoundaries(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name              string
		port              int
		timeout, lifetime time.Duration
		valid             bool
	}{
		{"defaults", 1, 0, 0, true},
		{"maximum", 65535, time.Nanosecond, math.MaxUint32 * time.Second, true},
		{"minimum lease", 443, 0, time.Second, true},
		{"negative port", -1, 0, 0, false},
		{"zero port", 0, 0, 0, false},
		{"port overflow", 65536, 0, 0, false},
		{"negative timeout", 443, -1, 0, false},
		{"negative lifetime", 443, 0, -1, false},
		{"truncated lease", 443, 0, time.Second - 1, false},
		{"lease overflow", 443, 0, (math.MaxUint32 + 1) * time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := realmPortMappingConfig{Timeout: tt.timeout, Lifetime: tt.lifetime}
			if config.valid(tt.port) != tt.valid {
				t.Fatal("unexpected port mapping validation result")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if mapper := newRealmPortMapper(ctx, "private", 443, realmPortMappingConfig{}); mapper != nil {
		t.Fatal("created a mapping after cancellation")
	}
	realmPortMapLoop(ctx, "private", nil)
}

type testRealmLease struct {
	lifetime         time.Duration
	renewals, closes int
	closeErr         error
}

func (m *testRealmLease) Lifetime() time.Duration { return m.lifetime }
func (m *testRealmLease) Renew(context.Context) (bool, error) {
	m.renewals++
	if m.renewals <= 2 {
		return false, errors.New("private gateway")
	}
	return m.renewals == 3, nil
}

func (m *testRealmLease) Close() error {
	m.closes++
	return m.closeErr
}

func TestRealmPortMapRenewal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := &testRealmLease{lifetime: 2 * time.Second}
		ctx, cancel := context.WithTimeout(t.Context(), 4500*time.Millisecond)
		defer cancel()
		stats, err := maintainRealmLease(ctx, m, zap.NewNop())
		if err != context.DeadlineExceeded || m.renewals != 4 || m.closes != 1 {
			t.Fatalf("renewals %d, closes %d, err %v", m.renewals, m.closes, err)
		}
		var buf bytes.Buffer
		if err := writeDiagnosticJSON(&buf, stats, err); err != nil {
			t.Fatal(err)
		}
		if buf.String() != `{"status":"timeout","stats":{"phase":"cleanup","renewals":2,"failures":2,"changes":1}}`+"\n" {
			t.Fatal("incorrect renewal summary after recovery")
		}
	})
}

func TestRealmPortMapCancelAndCleanup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := &testRealmLease{closeErr: errors.New("private gateway")}
	stats, err := maintainRealmLease(ctx, m, zap.NewNop())
	if err != m.closeErr || m.renewals != 0 || m.closes != 1 {
		t.Fatal("canceled lease should only attempt cleanup and report its failure")
	}
	var buf bytes.Buffer
	if err := writeDiagnosticJSON(&buf, stats, err); err != nil || strings.Contains(buf.String(), "private") {
		t.Fatal("cleanup failure leaked gateway data or failed to encode")
	}
}

type testRealmPacketConn struct {
	net.PacketConn
	closes int
}

func (c *testRealmPacketConn) Close() error {
	c.closes++
	return net.ErrClosed
}

func TestRealmPortMapConcurrentClose(t *testing.T) {
	t.Parallel()
	raw := &testRealmPacketConn{}
	cleanups := 0
	conn := &cleanupPacketConn{PacketConn: raw, cleanup: func() { cleanups++ }}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if conn.Close() != net.ErrClosed {
				t.Error("lost close error")
			}
		})
	}
	wg.Wait()
	if cleanups != 1 || raw.closes != 1 {
		t.Fatalf("cleanups %d, closes %d", cleanups, raw.closes)
	}
}

func TestRealmPortMapMerge(t *testing.T) {
	t.Parallel()
	first := netip.MustParseAddrPort("192.0.2.1:1")
	last := netip.MustParseAddrPort("[2001:db8::1]:443")
	addrs := []netip.AddrPort{first, last}
	for _, addr := range []netip.AddrPort{
		{},
		first, netip.MustParseAddrPort("192.0.2.2:0"),
		netip.MustParseAddrPort("0.0.0.0:80"), netip.MustParseAddrPort("[::1]:80"),
		netip.MustParseAddrPort("224.0.0.1:80"),
	} {
		if !slices.Equal(mergeMappedAddr(addrs, addr), addrs) {
			t.Error("accepted an invalid or duplicate mapping")
		}
	}
	middle := netip.MustParseAddrPort("192.0.2.2:65535")
	got := mergeMappedAddr(addrs, middle)
	if !slices.Equal(got, []netip.AddrPort{first, middle, last}) {
		t.Fatal("mapped endpoint inserted out of order")
	}
	got[0] = middle
	if addrs[0] != first {
		t.Fatal("mutated the original candidate list")
	}
}

func TestRealmPortMapUnusedSocket(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		claimed bool
	}{
		{"canceled before handshake", false},
		{"claimed by client", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := &testRealmPacketConn{}
			f := &singleUseConnFactory{Open: func() (net.PacketConn, error) { return raw, nil }}
			if tt.claimed {
				if _, err := f.New(nil); err != nil {
					t.Fatal(err)
				}
			}
			releaseUnusedRealmConn(&client.Config{ConnFactory: f})
			if tt.claimed && raw.closes != 0 || !tt.claimed && raw.closes != 1 {
				t.Fatalf("unexpected socket close count %d", raw.closes)
			}
		})
	}
}
