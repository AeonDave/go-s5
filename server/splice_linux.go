//go:build linux

package server

import (
	"io"
	"net"
)

// canSplice reports whether io.Copy(dst, src) reaches splice(2): TCP to TCP,
// or TCP paired with a Unix stream socket in either direction.
func canSplice(dst io.Writer, src io.Reader) bool {
	switch dst.(type) {
	case *net.TCPConn:
		switch src.(type) {
		case *net.TCPConn, *net.UnixConn:
			return true
		}
	case *net.UnixConn:
		_, ok := src.(*net.TCPConn)
		return ok
	}
	return false
}
