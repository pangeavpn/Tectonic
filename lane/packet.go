package lane

import "sync"

// packetSize is the size of a pooled packet buffer. Any packet of a tunnel
// with an ordinary MTU fits: at an MTU of 1420, a full one is 1452 bytes.
const packetSize = 1536

// packets holds the buffers of packets that have been written, for Send to
// copy the next ones into. All lanes share it, so what it holds goes by how
// many packets are queued at once and not by how many lanes there are.
var packets = sync.Pool{New: func() any { return new([packetSize]byte) }}

// copyPacket returns a copy of pkt, in a pooled buffer if it fits one.
func copyPacket(pkt []byte) []byte {
	if len(pkt) > packetSize {
		return append([]byte(nil), pkt...)
	}
	p := packets.Get().(*[packetSize]byte)
	return p[:copy(p[:], pkt)]
}

// freePacket gives back the buffer of a packet from copyPacket. Nothing may
// refer to the packet afterwards. A queue dropped whole need not give its
// packets back.
func freePacket(pkt []byte) {
	if cap(pkt) == packetSize {
		packets.Put((*[packetSize]byte)(pkt[:packetSize]))
	}
}
