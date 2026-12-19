package utils

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	Byte     = 1
	Kilobyte = Byte * 1000
	Megabyte = Kilobyte * 1000
	Gigabyte = Megabyte * 1000
	Terabyte = Gigabyte * 1000
)

// StringToBps converts a string to a bandwidth value in bytes per second.
// E.g. "100 Mbps", "512 kbps", "1g" are all valid.
func StringToBps(s string) (uint64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	spl := 0
	for i, c := range s {
		if c < '0' || c > '9' {
			spl = i
			break
		}
	}
	if spl == 0 {
		// No unit or no value
		return 0, errors.New("invalid format")
	}
	v, err := strconv.ParseUint(s[:spl], 10, 64)
	if err != nil {
		return 0, err
	}
	// All scaled units contain whole bytes. Divide the scale first so
	// representable byte rates don't overflow an intermediate bit count.
	var bytesPerUnit uint64
	switch strings.TrimSpace(s[spl:]) {
	case "b", "bps":
		return v / 8, nil
	case "k", "kb", "kbps":
		bytesPerUnit = Kilobyte / 8
	case "m", "mb", "mbps":
		bytesPerUnit = Megabyte / 8
	case "g", "gb", "gbps":
		bytesPerUnit = Gigabyte / 8
	case "t", "tb", "tbps":
		bytesPerUnit = Terabyte / 8
	default:
		return 0, errors.New("unsupported unit")
	}
	if v > math.MaxUint64/bytesPerUnit {
		return 0, strconv.ErrRange
	}
	return v * bytesPerUnit, nil
}

// ConvBandwidth handles both string and int types for bandwidth.
// When using string, it will be parsed as a bandwidth string with units.
// When using int, it will be parsed as a raw bandwidth in bytes per second.
// It does NOT support float types.
func ConvBandwidth(bw interface{}) (uint64, error) {
	switch bwT := bw.(type) {
	case string:
		return StringToBps(bwT)
	case int:
		if bwT < 0 {
			return 0, errors.New("negative bandwidth")
		}
		return uint64(bwT), nil
	default:
		return 0, fmt.Errorf("invalid type %T for bandwidth", bwT)
	}
}

// BandwidthDiagnostic distinguishes invalid input and overflow from a valid
// zero rate. It never includes the input or the conversion error text.
type BandwidthDiagnostic struct {
	Valid          bool
	Overflow       bool
	BytesPerSecond uint64
}

// DiagnoseBandwidth uses the same units and rounding as ConvBandwidth.
func DiagnoseBandwidth(bw any) BandwidthDiagnostic {
	rate, err := ConvBandwidth(bw)
	return BandwidthDiagnostic{
		Valid:          err == nil,
		Overflow:       errors.Is(err, strconv.ErrRange),
		BytesPerSecond: rate,
	}
}
