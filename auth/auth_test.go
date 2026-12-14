package auth

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/AeonDave/go-s5/internal/protocol"
)

type failWriter struct {
	calls int
	fail  int
	err   error
	buf   bytes.Buffer
}

func (w *failWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.fail {
		return 0, w.err
	}
	return w.buf.Write(p)
}

type shortWriter struct {
	calls int
	short int
	zero  bool
	buf   bytes.Buffer
}

func (w *shortWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.short {
		if w.zero {
			return 0, nil
		}
		if len(p) == 0 {
			return 0, nil
		}
		return w.buf.Write(p[:len(p)-1])
	}
	return w.buf.Write(p)
}

func TestNoAuthAuthenticatorCompletesShortWrite(t *testing.T) {
	writer := &shortWriter{short: 1}
	ctx, err := (NoAuthAuthenticator{}).Authenticate(nil, writer, "")
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if ctx == nil {
		t.Fatal("Authenticate() returned a nil context after writing the reply")
	}
	if got, want := writer.buf.Bytes(), []byte{protocol.VersionSocks5, protocol.MethodNoAuth}; !bytes.Equal(got, want) {
		t.Fatalf("authentication reply = %x, want %x", got, want)
	}
}

func TestNoAuthAuthenticatorRejectsNoProgressWriter(t *testing.T) {
	writer := &shortWriter{short: 1, zero: true}
	ctx, err := (NoAuthAuthenticator{}).Authenticate(nil, writer, "")
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Authenticate() error = %v, want %v", err, io.ErrShortWrite)
	}
	if ctx != nil {
		t.Fatalf("Authenticate() context = %+v, want nil on failed reply", ctx)
	}
}

func TestUserPassAuthenticatorCompletesShortWrites(t *testing.T) {
	request, err := protocol.NewUserPassRequest(protocol.UserPassAuthVersion, []byte("user"), []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		shortCall int
	}{
		{name: "method acknowledgement", shortCall: 1},
		{name: "authentication reply", shortCall: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &shortWriter{short: tc.shortCall}
			ctx, err := (UserPassAuthenticator{Credentials: StaticCredentials{"user": "pass"}}).Authenticate(bytes.NewReader(request.Bytes()), writer, "")
			if err != nil {
				t.Fatalf("Authenticate() error = %v", err)
			}
			if ctx == nil {
				t.Fatal("Authenticate() returned a nil context after completing writes")
			}
			if got, want := writer.buf.Bytes(), []byte{protocol.VersionSocks5, protocol.MethodUserPassAuth, protocol.UserPassAuthVersion, protocol.AuthSuccess}; !bytes.Equal(got, want) {
				t.Fatalf("authentication writes = %x, want %x", got, want)
			}
		})
	}
}

func TestUserPassAuthenticatorPropagatesSuccessReplyWriteError(t *testing.T) {
	request, err := protocol.NewUserPassRequest(protocol.UserPassAuthVersion, []byte("user"), []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	writeErr := errors.New("reply write failed")
	writer := &failWriter{fail: 2, err: writeErr}

	ctx, err := (UserPassAuthenticator{Credentials: StaticCredentials{"user": "pass"}}).Authenticate(bytes.NewReader(request.Bytes()), writer, "")
	if !errors.Is(err, writeErr) {
		t.Fatalf("Authenticate() error = %v, want %v", err, writeErr)
	}
	if ctx != nil {
		t.Fatalf("Authenticate() context = %+v, want nil when success reply fails", ctx)
	}
}

func TestUserPassAuthenticatorNilCredentialStoreDoesNotPanic(t *testing.T) {
	request, err := protocol.NewUserPassRequest(protocol.UserPassAuthVersion, []byte("user"), []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	writer := &shortWriter{}

	ctx, err := (UserPassAuthenticator{}).Authenticate(bytes.NewReader(request.Bytes()), writer, "")
	if !errors.Is(err, protocol.ErrUserAuthFailed) {
		t.Fatalf("Authenticate() error = %v, want %v", err, protocol.ErrUserAuthFailed)
	}
	if ctx != nil {
		t.Fatalf("Authenticate() context = %+v, want nil", ctx)
	}
	if got, want := writer.buf.Bytes(), []byte{protocol.VersionSocks5, protocol.MethodUserPassAuth, protocol.UserPassAuthVersion, protocol.AuthFailure}; !bytes.Equal(got, want) {
		t.Fatalf("authentication writes = %x, want %x", got, want)
	}
}
