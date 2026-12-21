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
	config := ConfigError{Field: "private-field", Reason: "private-reason"}
	for _, tt := range []struct {
		name string
		err  error
		want Classification
	}{
		{"nil", nil, Classification{Kind: KindNone}},
		{"typed nil", absent, Classification{Kind: KindNone}},
		{"wrapped typed nil", fmt.Errorf("outer: %w", absent), Classification{Kind: KindUnknown}},
		{"message lookalike", other, Classification{Kind: KindUnknown}},
		{"config", config, Classification{Kind: KindConfig}},
		{"config pointer", &config, Classification{Kind: KindConfig}},
		{"connect", ConnectError{Err: auth}, Classification{Kind: KindConnect}},
		{"wrapped connect", fmt.Errorf("outer: %w", &ConnectError{}), Classification{Kind: KindConnect}},
		{"auth", auth, Classification{Kind: KindAuth, StatusCode: 403}},
		{"wrapped auth", fmt.Errorf("outer: %w", &auth), Classification{Kind: KindAuth, StatusCode: 403}},
		{"dial", DialError{Message: "denied"}, Classification{Kind: KindDial}},
		{"dial pointer", &DialError{}, Classification{Kind: KindDial}},
		{"closed", &ClosedError{Err: other}, Classification{Kind: KindClosed}},
		{"closed value", ClosedError{Err: auth}, Classification{Kind: KindClosed}},
		{"protocol", ProtocolError{}, Classification{Kind: KindProtocol}},
		{"joined", errors.Join(absent, other, errors.Join(&ProtocolError{}, auth), config), Classification{Kind: KindProtocol}},
		{"joined unknown", errors.Join(absent, other), Classification{Kind: KindUnknown}},
		{"multiple wraps", fmt.Errorf("%w and %w", other, &auth), Classification{Kind: KindAuth, StatusCode: 403}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Classify(tt.err); got != tt.want {
				t.Errorf("Classify() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

type errorGroup []error

func (g errorGroup) Error() string   { panic("classification must not format errors") }
func (g errorGroup) Unwrap() []error { return g }

func TestClassifyBrokenWrapper(t *testing.T) {
	t.Parallel()
	// The promoted Unwrap methods panic on these nil embedded pointers.
	type single struct{ *ClosedError }
	type multi struct{ *errorGroup }
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"single", single{}},
		{"multi", multi{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.err); got.Kind != KindUnknown {
				t.Errorf("broken wrapper classified as %+v", got)
			}
			group := errors.Join(tt.err, AuthError{StatusCode: 401})
			if got := Classify(group); got != (Classification{Kind: KindAuth, StatusCode: 401}) {
				t.Errorf("lost sibling after broken wrapper: %+v", got)
			}
		})
	}
}

type errorLink struct{ next error }

func (l *errorLink) Error() string { panic("classification must not format errors") }
func (l *errorLink) Unwrap() error { return l.next }

func TestClassifyCyclicChain(t *testing.T) {
	t.Parallel()
	link := &errorLink{}
	link.next = link
	if got := Classify(link); got.Kind != KindUnknown {
		t.Fatalf("cycle classified as %+v", got)
	}

	// The same graph is safe for concurrent readers. A cyclic branch must
	// not hide a match in a later branch, even for non-comparable errors.
	group := errorGroup{nil, link, &AuthError{StatusCode: 401}}
	link.next = group
	for range 8 {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			if got := Classify(group); got != (Classification{Kind: KindAuth, StatusCode: 401}) {
				t.Errorf("Classify(group) = %+v", got)
			}
		})
	}
}

type growingChain int

func (e growingChain) Error() string { panic("classification must not format errors") }
func (e growingChain) Unwrap() error {
	if e == 4096 {
		panic("classification did not stop")
	}
	return e + 1
}

func TestClassifyBoundsTraversal(t *testing.T) {
	t.Parallel()
	if got := Classify(growingChain(0)); got.Kind != KindUnknown {
		t.Errorf("Classify(growingChain) = %+v", got)
	}
	children := make([]error, 4096)
	for i := range children {
		children[i] = (*ClosedError)(nil)
	}
	children[4095] = AuthError{}
	if got := Classify(errors.Join(children...)); got.Kind != KindUnknown {
		t.Errorf("match beyond the node limit: %+v", got)
	}
	children[4094] = AuthError{}
	if got := Classify(errors.Join(children...)); got.Kind != KindAuth {
		t.Errorf("missed match at the node limit: %+v", got)
	}
}
