package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	cudp "github.com/AeonDave/go-s5/client/udp"
	"github.com/AeonDave/go-s5/protocol"
)

func TestDialChainTLSHandshakeHonorsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := startStalledTLSHandshake(t, ctx, 5*time.Second)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialChain error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DialChain did not return after TLS handshake context cancellation")
	}
}

func TestDialChainTLSHandshakeHonorsHandshakeTimeout(t *testing.T) {
	const handshakeTimeout = 200 * time.Millisecond
	done := startStalledTLSHandshake(t, context.Background(), handshakeTimeout)

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialChain error = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DialChain did not return after the configured TLS handshake timeout")
	}
}

func TestUDPAssociateRelayResolutionHonorsContextCancellation(t *testing.T) {
	originalResolver := net.DefaultResolver
	lookupStarted := make(chan struct{}, 1)
	releaseLookup := make(chan struct{})
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case lookupStarted <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-releaseLookup:
				return nil, errors.New("test resolver released")
			}
		},
	}

	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	type associationResult struct {
		association *cudp.Association
		err         error
	}
	result := make(chan associationResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		association, _, err := New().UDPAssociate(ctx, clientConn)
		result <- associationResult{association: association, err: err}
	}()
	go func() {
		defer serverConn.Close()
		if _, err := protocol.ParseRequest(serverConn); err != nil {
			return
		}
		reply := protocol.Reply{
			Version:  protocol.VersionSocks5,
			Response: protocol.RepSuccess,
			BndAddr: protocol.AddrSpec{
				FQDN:     "relay.invalid",
				Port:     1080,
				AddrType: protocol.ATYPDomain,
			},
		}
		_, _ = serverConn.Write(reply.Bytes())
	}()

	t.Cleanup(func() {
		cancel()
		close(releaseLookup)
		_ = clientConn.Close()
		_ = serverConn.Close()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("UDP association setup goroutine did not stop")
		}
		net.DefaultResolver = originalResolver
	})

	select {
	case <-lookupStarted:
	case <-time.After(time.Second):
		t.Fatal("UDP association did not start relay DNS resolution")
	}
	cancel()

	select {
	case got := <-result:
		if got.association != nil {
			_ = got.association.Close()
		}
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("UDPAssociate error = %v, want context.Canceled", got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("UDPAssociate did not stop relay DNS resolution after context cancellation")
	}
}

func startStalledTLSHandshake(t *testing.T, ctx context.Context, handshakeTimeout time.Duration) <-chan error {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan net.Conn, 1)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, err := New(WithHandshakeTimeout(handshakeTimeout)).DialChain(ctx, []Hop{{
			Address:   listener.Addr().String(),
			TLSConfig: &tls.Config{InsecureSkipVerify: true}, // local peer deliberately withholds its TLS response
		}}, "", time.Second)
		done <- err
	}()

	var serverConn net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		if serverConn != nil {
			_ = serverConn.Close()
		}
		select {
		case <-acceptDone:
		case <-time.After(time.Second):
			t.Error("TLS test listener did not stop")
		}
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("TLS client goroutine did not stop")
		}
	})

	select {
	case serverConn = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("TLS client did not connect")
	}
	if err := serverConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set server read deadline: %v", err)
	}
	var recordHeader [5]byte
	if _, err := io.ReadFull(serverConn, recordHeader[:]); err != nil {
		t.Fatalf("read TLS record header: %v", err)
	}
	recordLen := int(recordHeader[3])<<8 | int(recordHeader[4])
	if _, err := io.CopyN(io.Discard, serverConn, int64(recordLen)); err != nil {
		t.Fatalf("read TLS ClientHello: %v", err)
	}
	if err := serverConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear server read deadline: %v", err)
	}
	return done
}
