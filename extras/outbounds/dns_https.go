package outbounds

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/apernet/hysteria/extras/v2/outbounds/tinydoh"
)

// NewDoHResolver resolves hostnames using DNS over HTTPS.
func NewDoHResolver(addr string, timeout time.Duration, sni string, insecure bool, next PluggableOutbound) PluggableOutbound {
	// User may provide just the IP address or full URL
	if !strings.HasPrefix(addr, "https://") {
		addr = fmt.Sprintf("https://%s/dns-query", addr)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: insecure,
	}
	r := &tinydoh.Resolver{
		URL: addr,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   timeoutOrDefault(timeout),
		},
	}
	return newDNSResolver(next, func(host string) *ResolveInfo {
		return lookupBoth(host, firstIP(r.LookupA), firstIP(r.LookupAAAA), 1)
	})
}

func firstIP(lookup func(string) ([]net.IP, error)) func(string) (net.IP, error) {
	return func(host string) (net.IP, error) {
		ips, err := lookup(host)
		if err != nil || len(ips) == 0 {
			return nil, err
		}
		return ips[0], nil
	}
}
