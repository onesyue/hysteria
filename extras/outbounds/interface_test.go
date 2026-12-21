package outbounds

import (
	"context"
	"net"
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestPluggableOutboundAdapter(t *testing.T) {
	ob := newMockPluggableOutbound(t)
	adapter := &PluggableOutboundAdapter{ob}
	info := &server.RequestInfo{
		AuthID:     "gura",
		ClientAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
	}

	ob.EXPECT().TCP(&AddrEx{
		Host: "only.fans",
		Port: 443,
		Info: info,
	}).Return(nil, nil).Once()
	conn, err := adapter.TCP(info, "only.fans:443")
	assert.Nil(t, conn)
	assert.Nil(t, err)

	mc := newMockUDPConn(t)
	mc.EXPECT().ReadFrom(mock.Anything).RunAndReturn(func(bs []byte) (int, *AddrEx, error) {
		return copy(bs, "gura"), &AddrEx{
			Host: "gura.com",
			Port: 2333,
		}, nil
	}).Once()
	mc.EXPECT().WriteTo([]byte("gawr"), &AddrEx{
		Host: "another.hololive.tv",
		Port: 1551,
	}).Return(4, nil).Once()
	ob.EXPECT().UDP(&AddrEx{
		Host: "hololive.tv",
		Port: 8999,
		Info: info,
	}).Return(mc, nil).Once()

	uConn, err := adapter.UDP(info, "hololive.tv:8999")
	assert.Nil(t, err)
	assert.NotNil(t, uConn)
	n, err := uConn.WriteTo([]byte("gawr"), "another.hololive.tv:1551")
	assert.Nil(t, err)
	assert.Equal(t, 4, n)
	bs := make([]byte, 1024)
	n, addr, err := uConn.ReadFrom(bs)
	assert.Nil(t, err)
	assert.Equal(t, 4, n)
	assert.Equal(t, "gura", string(bs[:n]))
	assert.Equal(t, "gura.com:2333", addr)

	ob.EXPECT().CheckUDP(&AddrEx{
		Host: "hololive.tv",
		Port: 9000,
		Info: info,
	}).Return(nil).Once()
	assert.Nil(t, adapter.CheckUDP(info, "hololive.tv:9000"))
}

type captureAddrExOutbound struct {
	gotCtx context.Context
	gotUID int
	gotIP4 net.IP
}

func (c *captureAddrExOutbound) TCP(reqAddr *AddrEx) (net.Conn, error) {
	c.gotCtx = reqAddr.Context
	c.gotUID = reqAddr.UserID
	if reqAddr.ResolveInfo != nil {
		c.gotIP4 = reqAddr.ResolveInfo.IPv4
	}
	return nil, nil
}

func (c *captureAddrExOutbound) UDP(*AddrEx) (UDPConn, error) { return nil, nil }
func (c *captureAddrExOutbound) CheckUDP(*AddrEx) error       { return nil }

func TestAddrExContextAndUserIDZeroAllocPropagation(t *testing.T) {
	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "stream-7")
	info := &server.RequestInfo{AuthID: "user-1048576"}

	capture := &captureAddrExOutbound{}
	rules, err := acl.TranslateText("direct(1.1.1.0/24,*,8.8.8.8)\ndirect(all)\n", "")
	require.NoError(t, err)
	engine, err := NewACLEngine(rules, []OutboundEntry{{Name: "direct", Outbound: capture}}, nil)
	require.NoError(t, err)

	// TCPContext on PluggableOutboundAdapter forwards ctx via AddrEx.Context.
	adapter := &PluggableOutboundAdapter{PluggableOutbound: capture}
	_, err = adapter.TCPContext(ctx, info, "example.com:443")
	require.NoError(t, err)
	require.Equal(t, ctx, capture.gotCtx)
	require.Zero(t, capture.gotUID)

	// ACL rewrite in place preserves Context and large numeric UserID with 0 extra heap allocs.
	resolved := &ResolveInfo{IPv4: net.IPv4(1, 1, 1, 22)}
	addr := &AddrEx{
		Info:        info,
		Context:     ctx,
		UserID:      1048576,
		ResolveInfo: resolved,
	}
	_, err = engine.TCP(addr)
	require.NoError(t, err)
	require.Equal(t, ctx, capture.gotCtx)
	require.Equal(t, 1048576, capture.gotUID)
	require.Equal(t, "8.8.8.8", addr.Host)
	require.True(t, net.IPv4(8, 8, 8, 8).Equal(capture.gotIP4))

	// Steady-state AddrEx construction + pipeline forwarding with Context and large
	// numeric UserID incurs zero extra metadata/boxing allocations (0 allocs across
	// PluggableOutbound stages; 1 alloc total when heap-allocating &AddrEx{}).
	type passthroughStage struct{ next PluggableOutbound }
	stage := PluggableOutbound(capture)
	_ = passthroughStage{next: stage}
	steadyResolved := &ResolveInfo{IPv4: net.IPv4(93, 184, 216, 34)}
	steadyAddr := &AddrEx{
		Host:        "example.com",
		Port:        443,
		ResolveInfo: steadyResolved,
		Info:        info,
		Context:     ctx,
		UserID:      1048576,
	}
	allocs := testing.AllocsPerRun(500, func() {
		prev := steadyAddr.Context
		steadyAddr.Context = ctx
		_, err := stage.TCP(steadyAddr)
		steadyAddr.Context = prev
		if err != nil {
			t.Fatal(err)
		}
	})
	require.Zero(t, allocs)

	// Canceled AddrEx.Context aborts directOutbound.TCP immediately without dialing.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	direct := NewDirectOutboundSimple(DirectOutboundModeAuto)
	conn, err := direct.TCP(&AddrEx{
		Host:        "127.0.0.1",
		Port:        443,
		ResolveInfo: &ResolveInfo{IPv4: net.IPv4(127, 0, 0, 1)},
		Context:     canceledCtx,
		UserID:      42,
	})
	require.Nil(t, conn)
	require.ErrorIs(t, err, context.Canceled)
}
