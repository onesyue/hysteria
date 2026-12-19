package utils

import "slices"

// PortUnionSummary describes the ranges currently in a PortUnion.
// ParsePortUnion has already reversed inverted endpoints and merged ranges.
type PortUnionSummary struct {
	RangeCount           int  // All input ranges, including inverted ones.
	InvertedRangeCount   int  // Ranges with Start > End, which match no ports.
	NormalizedRangeCount int  // Contiguous runs of matching ports.
	UniquePortCount      int  // Ports matched by at least one range.
	OverlapPortCount     int  // Ports matched by at least two ranges, counted once.
	IsNormalized         bool // Sorted, with no inverted, overlapping or adjacent ranges.
}

// Summary reports port coverage without modifying u or enumerating its ports.
func (u PortUnion) Summary() PortUnionSummary {
	s := PortUnionSummary{RangeCount: len(u)}
	ranges := slices.Clone(u)
	ranges.sortRanges()

	// Use exclusive ends so 65535 advances to 65536. Start before port 0
	// to distinguish the first range from a range adjacent to the previous one.
	coveredEnd, overlapEnd := -1, -1
	for _, r := range ranges {
		if r.Start > r.End {
			s.InvertedRangeCount++
			continue
		}
		start, end := int(r.Start), int(r.End)+1
		if start > coveredEnd {
			s.NormalizedRangeCount++
		}
		// Sorted starts let us skip any overlap already counted, even when
		// three or more ranges cover the same port.
		if start < coveredEnd {
			lo, hi := max(start, overlapEnd), min(end, coveredEnd)
			if lo < hi {
				s.OverlapPortCount += hi - lo
				overlapEnd = hi
			}
		}
		if end > coveredEnd {
			s.UniquePortCount += end - max(start, coveredEnd)
			coveredEnd = end
		}
	}
	s.IsNormalized = s.NormalizedRangeCount == len(u) && slices.Equal(u, ranges)
	return s
}
