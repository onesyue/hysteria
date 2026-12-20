package server

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"
)

func TestDiagnosticsSnapshotOnlyContainsCounts(t *testing.T) {
	var disabled *Diagnostics
	require.Zero(t, disabled.SnapshotWithReasons())
	for _, field := range reflect.VisibleFields(reflect.TypeFor[DiagnosticsSnapshotWithReasons]()) {
		if field.Anonymous && field.Type == reflect.TypeFor[DiagnosticsSnapshot]() {
			continue
		}
		require.Equal(t, reflect.Uint64, field.Type.Kind(), field.Name)
	}
}

func TestDiagnosticsUDPAdmissionAllocations(t *testing.T) {
	for _, d := range []*Diagnostics{nil, {}} {
		sm := newUDPSessionManager(&idleTestIO{}, &idleTestEvents{}, time.Minute, 1)
		sm.diagnostics = d
		fragment := udpMsg(1)
		fragment.FragCount = 2
		sm.feed(fragment)
		before := d.SnapshotWithReasons()
		allocs := testing.AllocsPerRun(1000, func() {
			if !sm.canAdmit(1) {
				t.Fatal("existing session rejected at capacity")
			}
		})
		require.Zero(t, allocs)
		require.Equal(t, before, d.SnapshotWithReasons())
		sm.cleanup(false)
	}
}

func TestDiagnosticsPreAuthReceive(t *testing.T) {
	var config Config
	require.Zero(t, config.Diagnostics.Snapshot())
	var d Diagnostics
	p := newPreAuthReceive(8)
	p.diagnostics = &d
	conn := new(quic.Conn)
	allow := false
	qc := &quic.Config{AllowConnectionReceive: func(*quic.Conn, uint64) bool { return allow }}
	p.wrapQUICConfig(qc)
	require.False(t, qc.AllowConnectionReceive(conn, 8))
	require.Zero(t, d.Snapshot(), "embedder refusal charged to local cap")
	allow = true
	require.True(t, qc.AllowConnectionReceive(conn, 8), "embedder refusal leaked quota")
	require.False(t, qc.AllowConnectionReceive(conn, 1))
	qc.ReleaseConnectionReceive(conn, 9)
	require.True(t, qc.AllowConnectionReceive(conn, 8))
	p.markAuthenticated(conn)
	require.True(t, qc.AllowConnectionReceive(conn, 9))
	qc.NotifyConnectionClosed(conn)
	got := d.Snapshot()
	require.Equal(t, DiagnosticsSnapshot{PreAuthReceiveRefusals: 1}, got)
	got.PreAuthReceiveRefusals++
	require.NotEqual(t, got, d.Snapshot())
}

func TestDisabledDiagnosticsAllocations(t *testing.T) {
	var d *Diagnostics
	p := newPreAuthReceive(1)
	conn := new(quic.Conn)
	require.True(t, p.allow(conn, 1))
	defer p.forget(conn)
	ctx := context.Background()
	allocs := testing.AllocsPerRun(1000, func() {
		if p.allow(conn, 1) {
			t.Fatal("receive limit ignored")
		}
		d.recordStreamCopy(ctx, errDisconnect)
		if d.SnapshotWithReasons() != (DiagnosticsSnapshotWithReasons{}) {
			t.Fatal("disabled diagnostics recorded events")
		}
	})
	require.Zero(t, allocs)
}

func TestDiagnosticsConcurrentUDPAdmission(t *testing.T) {
	const limit, attempts = 8, 64
	sm := newUDPSessionManager(&idleTestIO{}, &idleTestEvents{}, time.Minute, limit)
	sm.diagnostics = &Diagnostics{}
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Go(func() {
			fragment := udpMsg(uint32(i))
			fragment.FragCount = 2
			sm.feed(fragment)
			if got := sm.diagnostics.Snapshot(); got.UDPSessionsOpened > limit {
				t.Errorf("exceeded session cap: %+v", got)
			}
		})
	}
	wg.Wait()
	require.Equal(t, limit, sm.Count())
	want := DiagnosticsSnapshot{UDPSessionsOpened: limit, UDPSessionLimitDrops: attempts - limit}
	require.Equal(t, want, sm.diagnostics.Snapshot())
	for _, e := range sm.m {
		e.Last.Set(time.Now().Add(-2 * time.Minute))
	}
	for range limit {
		wg.Go(func() {
			sm.cleanup(true)
			got := sm.diagnostics.Snapshot()
			if got.UDPIdleCloses > got.UDPSessionsClosed || got.UDPSessionsClosed > got.UDPSessionsOpened {
				t.Errorf("inconsistent session counters: %+v", got)
			}
		})
	}
	wg.Wait()
	require.Zero(t, sm.Count())
	want.UDPSessionsClosed, want.UDPIdleCloses = limit, limit
	require.Equal(t, want, sm.diagnostics.Snapshot())
	sm.feed(udpMsg(1))
	sm.cleanup(false)
	sm.workers.Wait()
	want.UDPSessionsOpened++
	want.UDPSessionsClosed++
	require.Equal(t, want, sm.diagnostics.Snapshot(), "shutdown must not count as idle")
}
