package utils

import (
	"slices"
	"testing"
)

func TestPortUnion_Summary(t *testing.T) {
	tests := []struct {
		name string
		u    PortUnion
		want PortUnionSummary
	}{
		{
			name: "nil",
			want: PortUnionSummary{IsNormalized: true},
		},
		{
			name: "empty",
			u:    PortUnion{},
			want: PortUnionSummary{IsNormalized: true},
		},
		{
			name: "parsed ranges already merged",
			u:    ParsePortUnion("65535-0,0,65535"),
			want: PortUnionSummary{
				RangeCount: 1, NormalizedRangeCount: 1, UniquePortCount: 65536, IsNormalized: true,
			},
		},
		{
			name: "unsorted disjoint endpoints",
			u:    PortUnion{{65535, 65535}, {0, 0}},
			want: PortUnionSummary{RangeCount: 2, NormalizedRangeCount: 2, UniquePortCount: 2},
		},
		{
			name: "adjacency without overlap",
			u:    PortUnion{{0, 65534}, {65535, 65535}},
			want: PortUnionSummary{RangeCount: 2, NormalizedRangeCount: 1, UniquePortCount: 65536},
		},
		{
			name: "three identical full ranges",
			u:    PortUnion{{0, 65535}, {0, 65535}, {0, 65535}},
			want: PortUnionSummary{
				RangeCount: 3, NormalizedRangeCount: 1, UniquePortCount: 65536, OverlapPortCount: 65536,
			},
		},
		{
			name: "nested ranges and shared endpoints across a gap",
			u:    PortUnion{{2, 8}, {3, 5}, {4, 4}, {8, 9}, {65534, 65535}, {65535, 65535}},
			want: PortUnionSummary{
				RangeCount: 6, NormalizedRangeCount: 2, UniquePortCount: 10, OverlapPortCount: 5,
			},
		},
		{
			name: "manually inverted ranges match no ports",
			u:    PortUnion{{65535, 0}, {4, 3}, {0, 0}},
			want: PortUnionSummary{
				RangeCount: 3, InvertedRangeCount: 2, NormalizedRangeCount: 1, UniquePortCount: 1,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.u.Summary(); got != tt.want {
				t.Errorf("Summary() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPortUnion_SummaryConcurrentReaders(t *testing.T) {
	u := PortUnion{{5, 10}, {0, 6}, {3, 8}, {65535, 65535}}
	before := slices.Clone(u)
	want := PortUnionSummary{
		RangeCount: 4, NormalizedRangeCount: 2, UniquePortCount: 12, OverlapPortCount: 6,
	}
	for range 4 {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			if got := u.Summary(); got != want {
				t.Errorf("Summary() = %+v, want %+v", got, want)
			}
			if !slices.Equal(u, before) {
				t.Errorf("Summary changed receiver from %v to %v", before, u)
			}
		})
	}
}
