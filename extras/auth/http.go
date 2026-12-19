package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	httpAuthTimeout = 10 * time.Second
)

var _ server.Authenticator = &HTTPAuthenticator{}

var (
	errInvalidStatusCode = errors.New("invalid status code")
	errInvalidResponse   = errors.New("invalid authentication response")
)

type HTTPAuthenticator struct {
	Client *http.Client
	URL    string
}

func NewHTTPAuthenticator(url string, insecure bool) *HTTPAuthenticator {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: insecure,
	}
	return &HTTPAuthenticator{
		Client: &http.Client{
			Transport: tr,
			Timeout:   httpAuthTimeout,
		},
		URL: url,
	}
}

type httpAuthRequest struct {
	Addr string `json:"addr"`
	Auth string `json:"auth"`
	Tx   uint64 `json:"tx"`
}

type httpAuthResponse struct {
	OK bool   `json:"ok"`
	ID string `json:"id"`
}

func (a *HTTPAuthenticator) post(ctx context.Context, req *httpAuthRequest, limit int64) (*httpAuthResponse, error) {
	bs, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.URL, bytes.NewReader(bs))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	resp, err := a.Client.Do(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errInvalidStatusCode
	}
	body := resp.Body
	if limit >= 0 {
		body = http.MaxBytesReader(nil, body, limit)
	}
	respData, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var authResp httpAuthResponse
	if err := json.Unmarshal(respData, &authResp); err != nil {
		return nil, errInvalidResponse
	}
	return &authResp, nil
}

func (a *HTTPAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	return a.AuthenticateContext(context.Background(), addr, auth, tx)
}

// AuthenticateContext also honors caller cancellation and earlier deadlines.
func (a *HTTPAuthenticator) AuthenticateContext(ctx context.Context, addr net.Addr, auth string, tx uint64) (bool, string) {
	return a.authenticate(ctx, addr, auth, tx, -1)
}

type limitedHTTPAuthenticator struct {
	auth  *HTTPAuthenticator
	limit int64
}

// WithResponseLimit returns an authenticator that fails closed above n response
// bytes, including trailing whitespace. Non-positive limits allow no bytes.
// The original authenticator and its client are unchanged.
func (a *HTTPAuthenticator) WithResponseLimit(n int64) server.Authenticator {
	return &limitedHTTPAuthenticator{a, max(n, 0)}
}

func (a *limitedHTTPAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (bool, string) {
	return a.auth.authenticate(context.Background(), addr, auth, tx, a.limit)
}

func (a *HTTPAuthenticator) authenticate(ctx context.Context, addr net.Addr, auth string, tx uint64, limit int64) (bool, string) {
	if err := ctx.Err(); err != nil {
		recordFailure(err)
		return false, ""
	}
	req := &httpAuthRequest{
		Addr: addr.String(),
		Auth: auth,
		Tx:   tx,
	}
	resp, err := a.post(ctx, req, limit)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		recordFailure(err)
		return false, ""
	}
	return decision(resp.OK, resp.ID)
}
