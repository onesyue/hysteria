package tinydoh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// Match the outbound resolver's default when no client timeout is set.
	fallbackTimeout = 2 * time.Second
	maxMessageSize  = 65535 // RFC 8484, section 6
)

// Resolver supports concurrent lookups and snapshots. Configure it and
// its HTTP client before use and leave both unchanged during lookups.
type Resolver struct {
	URL        string
	HTTPClient *http.Client
}

// DiagnosticSnapshot contains no endpoint, query names or client references.
type DiagnosticSnapshot struct {
	Configured   bool
	CustomClient bool
	Timeout      time.Duration
}

func (r *Resolver) client() *http.Client {
	if r.HTTPClient != nil {
		return r.HTTPClient
	}
	return http.DefaultClient
}

// Snapshot reports the effective request timeout without issuing a request.
func (r *Resolver) Snapshot() DiagnosticSnapshot {
	if r == nil {
		return DiagnosticSnapshot{}
	}
	c := r.client()
	if c == nil {
		return DiagnosticSnapshot{}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = fallbackTimeout
	}
	return DiagnosticSnapshot{Configured: r.URL != "", CustomClient: r.HTTPClient != nil, Timeout: timeout}
}

func (r *Resolver) lookup(dnsType dnsmessage.Type, host string) ([]dnsmessage.Resource, error) {
	if r == nil || r.URL == "" {
		return nil, errors.New("no DoH URL provided")
	}
	client := r.client()
	if client == nil {
		return nil, errors.New("no DoH HTTP client available")
	}
	if !strings.HasSuffix(host, ".") {
		host += "."
	}
	name, err := dnsmessage.NewName(host)
	if err != nil {
		return nil, fmt.Errorf("failed to parse host %s: %w", host, err)
	}

	reqBuilder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		RecursionDesired: true,
	})
	reqBuilder.EnableCompression()
	err = reqBuilder.StartQuestions()
	if err != nil {
		return nil, fmt.Errorf("failed to start dns questions for host %s: %w", host, err)
	}
	err = reqBuilder.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsType,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to build dns question for host %s: %w", host, err)
	}
	reqMsg, err := reqBuilder.Finish()
	if err != nil {
		return nil, fmt.Errorf("failed to finish dns message for host %s: %w", host, err)
	}
	ctx := context.Background()
	if client.Timeout <= 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, fallbackTimeout)
		defer cancel()
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(reqMsg))
	if err != nil {
		return nil, fmt.Errorf("failed to create http request for host %s: %w", host, err)
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to perform http request for host %s: %w", host, err)
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("non-200 status-code=%d for host %s", httpResp.StatusCode, host)
	}
	if httpResp.Header.Get("Content-Type") != "application/dns-message" {
		return nil, fmt.Errorf("unexpected content-type=%s for host %s", httpResp.Header.Get("Content-Type"), host)
	}

	// Read one extra byte so an oversized response cannot pass as a valid prefix.
	limitedBody := io.LimitReader(httpResp.Body, maxMessageSize+1)
	respMsg, err := io.ReadAll(limitedBody)
	if err != nil {
		return nil, fmt.Errorf("failed to read http response body for host %s: %w", host, err)
	}
	if len(respMsg) > maxMessageSize {
		return nil, fmt.Errorf("oversized dns response for host %s", host)
	}
	parser := dnsmessage.Parser{}
	header, err := parser.Start(respMsg)
	if err != nil {
		return nil, fmt.Errorf("failed to parse dns message header for host %s: %w", host, err)
	}
	if !header.Response || header.ID != 0 || header.OpCode != 0 {
		return nil, fmt.Errorf("unexpected dns response header for host %s", host)
	}
	if header.Truncated {
		return nil, fmt.Errorf("truncated dns response for host %s", host)
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("dns query failed with %s for host %s", header.RCode, host)
	}
	q, err := parser.Question()
	if err != nil || q.Class != dnsmessage.ClassINET || q.Type != dnsType ||
		!strings.EqualFold(q.Name.String(), host) || parser.SkipQuestion() != dnsmessage.ErrSectionDone {
		return nil, fmt.Errorf("unexpected dns question for host %s", host)
	}
	// Check the wire lengths before decoding. A name such as a CNAME can
	// decode successfully even when its declared length runs past the end.
	bounds := parser
	if err := bounds.SkipAllAnswers(); err != nil {
		return nil, fmt.Errorf("invalid dns answer section: %w", err)
	}
	if err := bounds.SkipAllAuthorities(); err != nil {
		return nil, fmt.Errorf("invalid dns authority section: %w", err)
	}
	if err := bounds.SkipAllAdditionals(); err != nil {
		return nil, fmt.Errorf("invalid dns additional section: %w", err)
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		return nil, fmt.Errorf("failed to parse dns answers for host %s: %w", host, err)
	}
	for _, rr := range answers {
		if (rr.Header.Type == dnsmessage.TypeA && rr.Header.Length != net.IPv4len) ||
			(rr.Header.Type == dnsmessage.TypeAAAA && rr.Header.Length != net.IPv6len) {
			return nil, fmt.Errorf("invalid dns address length for host %s", host)
		}
	}
	return answers, nil
}

func (r *Resolver) LookupA(host string) ([]net.IP, error) {
	answers, err := r.lookup(dnsmessage.TypeA, host)
	if err != nil {
		return nil, err
	}
	var results []net.IP
	for _, rr := range answers {
		if rr.Header.Type == dnsmessage.TypeA {
			a := rr.Body.(*dnsmessage.AResource)
			results = append(results, a.A[:])
		}
	}
	return results, nil
}

func (r *Resolver) LookupAAAA(host string) ([]net.IP, error) {
	answers, err := r.lookup(dnsmessage.TypeAAAA, host)
	if err != nil {
		return nil, err
	}
	var results []net.IP
	for _, rr := range answers {
		if rr.Header.Type == dnsmessage.TypeAAAA {
			aaaa := rr.Body.(*dnsmessage.AAAAResource)
			results = append(results, aaaa.AAAA[:])
		}
	}
	return results, nil
}
