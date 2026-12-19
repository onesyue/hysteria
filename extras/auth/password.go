package auth

import (
	"net"
	"strings"
	"unicode/utf8"

	"github.com/apernet/hysteria/core/v2/server"
)

// Credentials travel in a header and may be forwarded through JSON or argv.
// Reject malformed text before case folding or JSON can replace invalid bytes.
func validCredential(s string) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

var _ server.Authenticator = &PasswordAuthenticator{}

// PasswordAuthenticator is a simple authenticator that checks the password against a single string.
type PasswordAuthenticator struct {
	Password string
}

func (a *PasswordAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	if a != nil && validCredential(auth) && auth == a.Password {
		return true, "user"
	} else {
		return false, ""
	}
}
