package errors

import (
	"errors"
	"fmt"
	"testing"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	var absent *ClosedError
	other := errors.New("protocol error: malformed")
	auth := AuthError{StatusCode: 403}
	config := ConfigError{Field: "ServerAddr", Reason: "missing"}
	for _, tt := range []struct {
		name string
		err  error
		want Classification
	}{
		{"nil", nil, Classification{Kind: KindNone}},
		{"typed nil", absent, Classification{Kind: KindNone}},
		{"message lookalike", other, Classification{Kind: KindUnknown}},
		{"config", config, Classification{Kind: KindConfig, Field: config.Field}},
		{"config pointer", &config, Classification{Kind: KindConfig, Field: config.Field}},
		{"connect", ConnectError{Err: auth}, Classification{Kind: KindConnect}},
		{"wrapped connect", fmt.Errorf("outer: %w", &ConnectError{}), Classification{Kind: KindConnect}},
		{"auth", auth, Classification{Kind: KindAuth, StatusCode: 403}},
		{"wrapped auth", fmt.Errorf("outer: %w", &auth), Classification{Kind: KindAuth, StatusCode: 403}},
		{"dial", DialError{Message: "denied"}, Classification{Kind: KindDial}},
		{"closed", &ClosedError{Err: other}, Classification{Kind: KindClosed}},
		{"protocol", ProtocolError{}, Classification{Kind: KindProtocol}},
		{"joined", errors.Join(absent, other, errors.Join(&ProtocolError{}, auth), config), Classification{Kind: KindProtocol}},
		{"joined unknown", errors.Join(absent, other), Classification{Kind: KindUnknown}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Classify(tt.err); got != tt.want {
				t.Errorf("Classify() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
