package outbounds

import (
	"errors"
	"net"
	"reflect"
	"strings"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

const (
	aclCacheSize = 1024
)

var errRejected = errors.New("rejected")

// aclEngine is a PluggableOutbound that dispatches connections to different
// outbounds based on ACL rules.
// There are 3 built-in outbounds:
// - direct: directOutbound, auto mode
// - reject: reject the connection
// - default: first outbound in the list, or if the list is empty, equal to direct
// If the user-defined outbounds contain any of the above names, they will
// override the built-in outbounds.
type aclEngine struct {
	RuleSet     acl.CompiledRuleSet[PluggableOutbound]
	Default     PluggableOutbound
	diagnostics *Diagnostics
}

type OutboundEntry struct {
	Name     string
	Outbound PluggableOutbound
}

func missingOutbound(ob PluggableOutbound) bool {
	v := reflect.ValueOf(ob)
	return ob == nil || (v.Kind() == reflect.Pointer && v.IsNil())
}

// NewACLEngine creates an ACL engine from expr-based rules.
// Each dispatch passes a private address to the selected outbound, which
// may itself replace the host or resolve it even when no ACL rule matched.
func NewACLEngine(rules []acl.Rule, outbounds []OutboundEntry, geoLoader acl.GeoLoader) (PluggableOutbound, error) {
	for _, entry := range outbounds {
		// A nil match means "use default" and cannot represent a named route.
		if missingOutbound(entry.Outbound) {
			return nil, errors.New("missing ACL outbound")
		}
	}
	obMap := outboundsToMap(outbounds)
	rs, err := acl.Compile[PluggableOutbound](rules, obMap, aclCacheSize, geoLoader)
	if err != nil {
		return nil, err
	}
	return &aclEngine{RuleSet: rs, Default: obMap["default"]}, nil
}

func outboundsToMap(outbounds []OutboundEntry) map[string]PluggableOutbound {
	obMap := make(map[string]PluggableOutbound)
	for _, ob := range outbounds {
		obMap[strings.ToLower(ob.Name)] = ob.Outbound
	}
	// Add built-in outbounds if not overridden
	if _, ok := obMap["direct"]; !ok {
		obMap["direct"] = NewDirectOutboundSimple(DirectOutboundModeAuto)
	}
	if _, ok := obMap["reject"]; !ok {
		obMap["reject"] = &aclRejectOutbound{}
	}
	if _, ok := obMap["default"]; !ok {
		if len(outbounds) > 0 {
			obMap["default"] = outbounds[0].Outbound
		} else {
			obMap["default"] = obMap["direct"]
		}
	}
	return obMap
}

func (a *aclEngine) handle(reqAddr *AddrEx, proto acl.Protocol) (PluggableOutbound, *AddrEx) {
	if reqAddr == nil {
		if d := a.diagnostics; d != nil {
			d.mu.Lock()
			d.totals.ACLInvalid++
			d.mu.Unlock()
		}
		return &aclRejectOutbound{}, nil
	}
	target := *reqAddr
	reqAddr = &target
	req := acl.Request{
		Proto: proto,
		Host:  reqAddr.Host,
		Port:  reqAddr.Port,
	}
	if reqAddr.ResolveInfo != nil {
		req.IPv4 = reqAddr.ResolveInfo.IPv4
		req.IPv6 = reqAddr.ResolveInfo.IPv6
	}
	if reqAddr.Info != nil {
		req.AuthID = reqAddr.Info.AuthID
		req.ClientAddr = reqAddr.Info.ClientAddr
	}
	ob, hijackIP := a.RuleSet.Match(&req)
	matched := ob != nil
	if !matched {
		ob = a.Default
	}
	if d := a.diagnostics; d != nil {
		_, rejected := ob.(*aclRejectOutbound)
		d.recordACL(matched, rejected, hijackIP != nil)
	}
	if hijackIP != nil {
		// We must rewrite both Host & ResolveInfo,
		// as some outbounds only care about Host.
		reqAddr.Host = hijackIP.String()
		if ip4 := hijackIP.To4(); ip4 != nil {
			reqAddr.ResolveInfo = &ResolveInfo{IPv4: ip4}
		} else {
			reqAddr.ResolveInfo = &ResolveInfo{IPv6: hijackIP}
		}
	}
	return ob, reqAddr
}

func (a *aclEngine) TCP(reqAddr *AddrEx) (net.Conn, error) {
	ob, reqAddr := a.handle(reqAddr, acl.ProtocolTCP)
	return ob.TCP(reqAddr)
}

func (a *aclEngine) UDP(reqAddr *AddrEx) (UDPConn, error) {
	ob, reqAddr := a.handle(reqAddr, acl.ProtocolUDP)
	return ob.UDP(reqAddr)
}

func (a *aclEngine) CheckUDP(reqAddr *AddrEx) error {
	ob, reqAddr := a.handle(reqAddr, acl.ProtocolUDP)
	return ob.CheckUDP(reqAddr)
}

type aclRejectOutbound struct{}

func (a *aclRejectOutbound) TCP(reqAddr *AddrEx) (net.Conn, error) {
	return nil, errRejected
}

func (a *aclRejectOutbound) UDP(reqAddr *AddrEx) (UDPConn, error) {
	return nil, errRejected
}

func (a *aclRejectOutbound) CheckUDP(reqAddr *AddrEx) error {
	return errRejected
}
