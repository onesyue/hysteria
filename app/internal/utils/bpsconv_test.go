package utils

import (
	"math"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStringToBps(t *testing.T) {
	type args struct {
		s string
	}
	tests := []struct {
		name    string
		args    args
		want    uint64
		wantErr bool
	}{
		{"bps", args{"800 bps"}, 100, false},
		{"kbps", args{"800 kbps"}, 100_000, false},
		{"mbps", args{"800 mbps"}, 100_000_000, false},
		{"gbps", args{"800 gbps"}, 100_000_000_000, false},
		{"tbps", args{"800 tbps"}, 100_000_000_000_000, false},
		{"mbps simp", args{"100m"}, 12_500_000, false},
		{"gbps simp upper", args{"2G"}, 250_000_000, false},
		{"kbps within range", args{"147573952589676412 kbps"}, 18_446_744_073_709_551_500, false},
		{"kbps out of range", args{"147573952589676413 kbps"}, 0, true},
		{"fractional byte", args{"7 bps"}, 0, false},
		{"negative", args{" -1 Mbps "}, 0, true},
		{"overflowing digits", args{"18446744073709551616 bps"}, 0, true},
		{"largest bps", args{"18446744073709551615 bps"}, math.MaxUint64 / 8, false},
		{"invalid 1", args{"damn"}, 0, true},
		{"invalid 2", args{"6444"}, 0, true},
		{"invalid 3", args{"5.4 mbps"}, 0, true},
		{"invalid 4", args{"kbps"}, 0, true},
		{"invalid 5", args{"1234 5678 gbps"}, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := StringToBps(tt.args.s)
			if (err != nil) != tt.wantErr {
				t.Errorf("StringToBps() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("StringToBps() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBandwidthBoundaries(t *testing.T) {
	for unit, factor := range map[string]uint64{
		"k": Kilobyte / 8, "m": Megabyte / 8, "g": Gigabyte / 8, "t": Terabyte / 8,
	} {
		t.Run(unit, func(t *testing.T) {
			limit := uint64(math.MaxUint64) / factor
			got, err := ConvBandwidth(strconv.FormatUint(limit, 10) + unit)
			require.NoError(t, err)
			require.Equal(t, limit*factor, got)
			got, err = ConvBandwidth(strconv.FormatUint(limit+1, 10) + unit)
			require.ErrorIs(t, err, strconv.ErrRange)
			require.Zero(t, got)
		})
	}
}

func TestBandwidthRejections(t *testing.T) {
	enableTestDiagnostics(t)
	for _, input := range []any{-1, 1.5, "-2 kbps", "2 xyz", "18446744073709551616 bps", "18446744073709551615k"} {
		got, err := ConvBandwidth(input)
		require.Error(t, err)
		require.Zero(t, got)
	}
	for _, input := range []any{0, 1, "0 bps", "8 bps"} {
		_, err := ConvBandwidth(input)
		require.NoError(t, err)
	}
	require.Equal(t, DiagnosticSnapshot{BPSRejections: 6}, Diagnostics())
}

func TestDiagnosticsLifecycle(t *testing.T) {
	require.Nil(t, diagnostics.Load())
	_, _ = StringToBps("bad")
	require.Zero(t, Diagnostics())
	enableTestDiagnostics(t)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			SetDiagnosticsEnabled(true)
			_, _ = StringToBps("bad")
			_ = Diagnostics()
		})
	}
	wg.Wait()
	require.Equal(t, DiagnosticSnapshot{BPSRejections: 32}, Diagnostics())
	SetDiagnosticsEnabled(false)
	require.Zero(t, Diagnostics())
	SetDiagnosticsEnabled(true)
	require.Zero(t, Diagnostics())
}
