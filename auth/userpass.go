package auth

import (
	"io"

	"github.com/AeonDave/go-s5/internal/protocol"
)

// UserPassAuthenticator implements Username/Password authentication
// (RFC 1929, method 0x02) backed by a CredentialStore.
type UserPassAuthenticator struct {
	Credentials CredentialStore
}

// GetCode implements Authenticator.
func (a UserPassAuthenticator) GetCode() uint8 { return protocol.MethodUserPassAuth }

// Authenticate implements Authenticator: it runs the RFC 1929
// sub-negotiation and validates the pair against the credential store. On
// success the AContext payload carries the authenticated "username".
func (a UserPassAuthenticator) Authenticate(reader io.Reader, writer io.Writer, userAddr string) (*AContext, error) {
	if err := protocol.WriteFrame(writer, []byte{protocol.VersionSocks5, protocol.MethodUserPassAuth}); err != nil {
		return nil, err
	}

	nup, err := protocol.ParseUserPassRequest(reader)
	if err != nil {
		return nil, err
	}

	if a.Credentials == nil || !a.Credentials.Valid(string(nup.User), string(nup.Pass), userAddr) {
		if err := protocol.WriteFrame(writer, []byte{protocol.UserPassAuthVersion, protocol.AuthFailure}); err != nil {
			return nil, err
		}
		return nil, protocol.ErrUserAuthFailed
	}

	if err := protocol.WriteFrame(writer, []byte{protocol.UserPassAuthVersion, protocol.AuthSuccess}); err != nil {
		return nil, err
	}
	return &AContext{
		Method: protocol.MethodUserPassAuth,
		Payload: map[string]string{
			"username": string(nup.User),
		},
	}, nil
}
