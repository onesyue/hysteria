package auth

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDiagnostics(t *testing.T) {
	var d Diagnostics
	base := NewUserPassAuthenticator(map[string]string{"private-user": "secret:password"})
	base.Authenticate(nil, "invalid", 0)
	require.Equal(t, Snapshot{}, d.Snapshot())

	a := d.Wrap(base)
	b := d.Wrap(&PasswordAuthenticator{Password: "another-secret"})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if ok, id := a.Authenticate(nil, "private-user:secret:password", 0); !ok || id != "private-user" {
				t.Error("wrapper changed authentication")
			}
			if ok, id := b.Authenticate(nil, "", 0); ok || id != "" {
				t.Error("wrapper accepted empty credential")
			}
			_ = d.Snapshot()
		})
	}
	wg.Wait()
	got := d.Snapshot()
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, `{"Accepted":32,"Rejected":32}`, string(raw))
	got.Accepted = 0
	require.NotEqual(t, got, d.Snapshot())
	require.Equal(t, Snapshot{Accepted: 32, Rejected: 32}, d.Snapshot())
}
