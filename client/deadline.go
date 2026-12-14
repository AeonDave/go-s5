package client

import (
	"context"
	"errors"
	"net"
	"time"
)

// beginIO bounds one negotiation step. If cancellation has already started,
// wait for the interrupt before resetting the deadline: a late callback must
// never poison the next operation on the same connection.
func beginIO(ctx context.Context, conn net.Conn, timeout time.Duration) (func(*error), error) {
	if conn == nil {
		return nil, errors.New("nil connection")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if timeout > 0 {
		if t := time.Now().Add(timeout); deadline.IsZero() || t.Before(deadline) {
			deadline = t
		}
	}
	if !deadline.IsZero() {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	var stop func() bool
	var done chan struct{}
	if ctx.Done() != nil {
		done = make(chan struct{})
		stop = context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
			close(done)
		})
	}
	return func(err *error) {
		interrupted := stop != nil && !stop()
		if interrupted {
			<-done
		}
		if interrupted || !deadline.IsZero() {
			_ = conn.SetDeadline(time.Time{})
		}
		if *err != nil && ctx.Err() != nil {
			*err = errors.Join(ctx.Err(), *err)
		}
	}, nil
}
