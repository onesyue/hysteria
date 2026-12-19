package redirect

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"unsafe"
)

func TestMissingClient(t *testing.T) {
	for _, r := range []*TCPRedirect{nil, {}} {
		if !errors.Is(r.ListenAndServe(&net.TCPAddr{Port: -1}), errMissingClient) {
			t.Fatal("accepted missing client")
		}
	}
}

func TestOriginalDst(t *testing.T) {
	for _, tc := range []struct {
		name    string
		family  uint16
		size    uint32
		port    [2]byte
		wantLen int
	}{
		{"v4 fallback", syscall.AF_INET, syscall.SizeofSockaddrInet4, [2]byte{1, 2}, net.IPv4len},
		{"v6", syscall.AF_INET6, syscall.SizeofSockaddrInet6, [2]byte{1, 2}, net.IPv6len},
		{"short v4", syscall.AF_INET, syscall.SizeofSockaddrInet4 - 1, [2]byte{1, 2}, 0},
		{"short v6", syscall.AF_INET6, syscall.SizeofSockaddrInet6 - 1, [2]byte{1, 2}, 0},
		{"oversize", syscall.AF_INET6, syscall.SizeofSockaddrInet6 + 1, [2]byte{1, 2}, 0},
		{"unknown family", 0, syscall.SizeofSockaddrInet4, [2]byte{1, 2}, 0},
		{"zero port", syscall.AF_INET6, syscall.SizeofSockaddrInet6, [2]byte{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := getOriginalDst(0, func(_, level, _ uintptr, val unsafe.Pointer, size *uint32) error {
				calls++
				raw := (*sockAddr)(val)
				wantSize := uint32(syscall.SizeofSockaddrInet6)
				if level == syscall.SOL_IP {
					wantSize = syscall.SizeofSockaddrInet4
				}
				if *size != wantSize || *raw != (sockAddr{}) {
					t.Fatal("reused stale buffer")
				}
				if tc.family == syscall.AF_INET && level == syscall.SOL_IPV6 {
					*size, raw.family = 0, syscall.AF_INET6
					return syscall.ENOPROTOOPT
				}
				if tc.wantLen == 0 {
					*size = tc.size
				}
				raw.family, raw.port = tc.family, tc.port
				raw.data[3], raw.data[19] = 1, 2
				return nil
			})
			if tc.wantLen == 0 {
				if err == nil || got != nil {
					t.Fatal("accepted invalid socket address")
				}
				return
			}
			if err != nil || got == nil || got.Port != 258 || len(got.IP) != tc.wantLen {
				t.Fatal("bad destination length or port")
			}
			if tc.wantLen == net.IPv4len && (calls != 2 || got.IP[3] != 1) ||
				tc.wantLen == net.IPv6len && (calls != 1 || got.IP[15] != 2) {
				t.Fatal("wrong address bytes or lookup order")
			}
		})
	}
}

func TestOriginalDstLookupFailures(t *testing.T) {
	v6, v4 := errors.New("v6"), errors.New("v4")
	got, err := getOriginalDst(0, func(_, level, _ uintptr, _ unsafe.Pointer, _ *uint32) error {
		if level == syscall.SOL_IPV6 {
			return v6
		}
		return v4
	})
	if got != nil || !errors.Is(err, v6) || !errors.Is(err, v4) {
		t.Fatal("lost lookup error")
	}
}
