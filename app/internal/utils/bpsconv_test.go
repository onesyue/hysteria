package utils

import "testing"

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
		{"negative", args{" -1 Mbps "}, 0, true},
		{"sub-byte", args{"7 bps"}, 0, false},
		{"max bits", args{"18446744073709551615 bps"}, 2305843009213693951, false},
		{"numeric overflow", args{"18446744073709551616 bps"}, 0, true},
		{"max scaled", args{"147573952589676412 k"}, 18446744073709551500, false},
		{"scaled overflow", args{"147573952589676413 k"}, 0, true},
		{"large terabits", args{"147573952 Tbps"}, 18446744000000000000, false},
		{"terabit overflow", args{"147573953 Tbps"}, 0, true},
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

func TestConvBandwidthNegative(t *testing.T) {
	if v, err := ConvBandwidth(-1); err == nil || v != 0 {
		t.Fatalf("ConvBandwidth(-1) = %d, %v", v, err)
	}
}

func TestDiagnoseBandwidth(t *testing.T) {
	for _, tt := range []struct {
		name string
		bw   any
		want BandwidthDiagnostic
	}{
		{"raw bytes", 123, BandwidthDiagnostic{Valid: true, BytesPerSecond: 123}},
		{"unit", " 8 MbPS ", BandwidthDiagnostic{Valid: true, BytesPerSecond: 1000000}},
		{"zero", "0b", BandwidthDiagnostic{Valid: true}},
		{"negative", -1, BandwidthDiagnostic{}},
		{"invalid input", "auth=private", BandwidthDiagnostic{}},
		{"float", 1.5, BandwidthDiagnostic{}},
		{"numeric overflow", "18446744073709551616 b", BandwidthDiagnostic{Overflow: true}},
		{"scaled overflow", "147573953t", BandwidthDiagnostic{Overflow: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := DiagnoseBandwidth(tt.bw); got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
