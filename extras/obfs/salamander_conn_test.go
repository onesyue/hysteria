package obfs

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
)

type salamanderTestConn struct {
	fakePlainConn
	read  func([]byte) (int, net.Addr, error)
	write func([]byte, net.Addr) (int, error)
}

func (c salamanderTestConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.read(p)
}

func (c salamanderTestConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.write(p, addr)
}

func wrapSalamander(t *testing.T, conn net.PacketConn) net.PacketConn {
	t.Helper()
	c, err := WrapPacketConnSalamander(conn, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSalamanderWriteTo(t *testing.T) {
	const maxPayload = udpBufferSize - smSaltLen
	dst := &net.UDPAddr{}
	for _, tc := range []struct {
		name      string
		size      int
		written   int
		writeErr  error
		wantCalls int
		wantN     int
		wantErr   error
	}{
		{"empty", 0, 0, nil, 0, 0, nil},
		{"max", maxPayload, udpBufferSize, nil, 1, maxPayload, nil},
		{"oversize", maxPayload + 1, 0, nil, 0, 0, io.ErrShortBuffer},
		{"short", 32, smSaltLen + 31, nil, 1, 0, io.ErrShortWrite},
		{"zero", 32, 0, nil, 1, 0, io.ErrShortWrite},
		{"transport error", 32, 1, net.ErrClosed, 1, 0, net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			conn := wrapSalamander(t, salamanderTestConn{
				write: func(p []byte, addr net.Addr) (int, error) {
					calls++
					if len(p) != tc.size+smSaltLen || addr != dst {
						t.Errorf("wire length %d, destination %v", len(p), addr)
					}
					return tc.written, tc.writeErr
				},
			})
			n, err := conn.WriteTo(make([]byte, tc.size), dst)
			if n != tc.wantN || err != tc.wantErr || calls != tc.wantCalls {
				t.Fatalf("WriteTo = (%d, %v), calls = %d", n, err, calls)
			}
		})
	}
}

func TestSalamanderReadFrom(t *testing.T) {
	src := &net.UDPAddr{}
	plain := bytes.Repeat([]byte{0xab}, udpBufferSize-smSaltLen)
	var frame []byte
	sender := wrapSalamander(t, salamanderTestConn{
		write: func(p []byte, addr net.Addr) (int, error) {
			frame = bytes.Clone(p)
			return len(p), nil
		},
	})
	if n, err := sender.WriteTo(plain, src); n != len(plain) || err != nil {
		t.Fatalf("WriteTo = (%d, %v)", n, err)
	}

	// Simulate a UDP socket that silently truncates to the supplied buffer.
	for _, tc := range []struct {
		name    string
		packets [][]byte
		size    int
		lastErr error
		want    []byte
	}{
		{"skip malformed", [][]byte{nil, frame[:smSaltLen-1], frame[:smSaltLen], frame}, len(plain), nil, plain},
		{"skip truncated", [][]byte{make([]byte, udpBufferSize+1), frame}, len(plain), nil, plain},
		{"skip too large for caller", [][]byte{frame, frame[:smSaltLen+1]}, 1, nil, plain[:1]},
		{"empty with error", [][]byte{nil}, 1, net.ErrClosed, nil},
		{"invalid with error", [][]byte{frame[:smSaltLen]}, 1, net.ErrClosed, nil},
		{"oversize with error", [][]byte{make([]byte, udpBufferSize+1)}, len(plain), net.ErrClosed, nil},
		{"data with error", [][]byte{frame}, len(plain), net.ErrClosed, plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packets := tc.packets
			conn := wrapSalamander(t, salamanderTestConn{
				read: func(p []byte) (int, net.Addr, error) {
					if len(packets) == 0 {
						t.Fatal("unexpected extra read")
					}
					n := copy(p, packets[0])
					packets = packets[1:]
					if len(packets) == 0 {
						return n, src, tc.lastErr
					}
					return n, nil, nil
				},
			})
			buf := bytes.Repeat([]byte{0xaa}, tc.size+1)
			want := bytes.Clone(buf)
			copy(want, tc.want)
			n, addr, err := conn.ReadFrom(buf[:tc.size])
			if n != len(tc.want) || addr != src || err != tc.lastErr || !bytes.Equal(buf, want) {
				t.Fatalf("ReadFrom = (%d, %v, %v), remaining packets = %d", n, addr, err, len(packets))
			}
		})
	}
}

func TestSalamanderEmptyReadBuffer(t *testing.T) {
	conn := wrapSalamander(t, salamanderTestConn{
		read: func([]byte) (int, net.Addr, error) {
			t.Fatal("empty buffer must not consume a datagram")
			return 0, nil, nil
		},
	})
	if n, addr, err := conn.ReadFrom(nil); n != 0 || addr != nil || err != io.ErrShortBuffer {
		t.Fatalf("ReadFrom(nil) = (%d, %v, %v)", n, addr, err)
	}
}

func TestSalamanderConcurrentPacketConn(t *testing.T) {
	peer, err := newSalamanderObfuscator([]byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	reply := bytes.Repeat([]byte{0xa5}, 1200)
	conn := wrapSalamander(t, salamanderTestConn{
		read: func(p []byte) (int, net.Addr, error) {
			return peer.Obfuscate(reply, p), nil, nil
		},
		write: func(p []byte, addr net.Addr) (int, error) {
			var decoded [udpBufferSize]byte
			n := peer.Deobfuscate(p, decoded[:])
			if n == 0 || !bytes.Equal(decoded[:n], bytes.Repeat([]byte{byte(n)}, n)) {
				t.Error("corrupt outbound packet")
			}
			return len(p), nil
		},
	})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			size := 31 + i
			p := bytes.Repeat([]byte{byte(size)}, size)
			buf := make([]byte, len(reply))
			for range 100 {
				if n, err := conn.WriteTo(p, nil); n != size || err != nil {
					t.Errorf("WriteTo = (%d, %v)", n, err)
					return
				}
				if n, _, err := conn.ReadFrom(buf); n != len(reply) || err != nil || !bytes.Equal(buf, reply) {
					t.Errorf("bad reply: ReadFrom = (%d, %v)", n, err)
					return
				}
			}
		})
	}
	wg.Wait()
}
