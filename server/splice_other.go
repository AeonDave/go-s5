//go:build !linux

package server

import "io"

// canSplice is false where the runtime has no socket-to-socket splice.
func canSplice(io.Writer, io.Reader) bool { return false }
