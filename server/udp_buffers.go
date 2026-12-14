package server

const (
	// tcpBufferSize matches io.Copy: larger buffers did not measurably raise
	// relay throughput and every non-spliced direction holds one while open.
	tcpBufferSize = 32 << 10
	// The UDP length field is 16 bits. A full-size receive buffer avoids
	// platform-dependent truncation (Linux) or WSAEMSGSIZE (Windows).
	udpBufferSize = 1 << 16
)

// udpBatchBufs manages the pooled buffers posted to batched reads, growing
// them adaptively so idle flows stay cheap and hot flows reach full batching.
type udpBatchBufs struct {
	pool   BufferPool
	bufs   [][]byte
	pooled [][]byte
}

func (sf *Server) newUDPBatchBufs() *udpBatchBufs {
	b := &udpBatchBufs{pool: sf.udpBuffers}
	b.growTo(udpBatchInitial)
	return b
}

func (b *udpBatchBufs) growTo(n int) {
	for len(b.bufs) < n && len(b.bufs) < udpBatchSize {
		raw := b.pool.Get()
		if cap(raw) < udpBufferSize {
			// A small custom pool must not silently truncate valid datagrams.
			b.pool.Put(raw)
			raw = make([]byte, udpBufferSize)
		} else {
			b.pooled = append(b.pooled, raw)
		}
		b.bufs = append(b.bufs, raw[:cap(raw)])
	}
}

// onRead doubles the posted set when the last read filled every buffer,
// reporting whether the set grew so callers can refresh derived views.
func (b *udpBatchBufs) onRead(n int) bool {
	if n == len(b.bufs) && len(b.bufs) < udpBatchSize {
		b.growTo(len(b.bufs) * 2)
		return true
	}
	return false
}

func (b *udpBatchBufs) release() {
	for _, raw := range b.pooled {
		b.pool.Put(raw)
	}
}
