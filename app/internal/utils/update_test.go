package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpdateCheckerMissingClient(t *testing.T) {
	for _, tc := range []struct {
		name    string
		checker *UpdateChecker
	}{
		{"nil checker", nil},
		{"zero checker", &UpdateChecker{}},
		{"nil tunnel", NewClientUpdateChecker("", "", "", "", nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := tc.checker.Check()
			require.Error(t, err)
			require.Nil(t, resp)
		})
	}
}
