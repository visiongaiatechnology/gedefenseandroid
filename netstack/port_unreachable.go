package main

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	portUnreachableInterval = time.Second
	portUnreachableMaxFlows = 1024
)

// portUnreachableSender gives a blocked UDP/QUIC flow a fast, protocol-correct failure signal
// instead of a silent blackhole. It is deliberately per-flow rate-capped and bounded: a hostile
// destination cannot turn the refusal path into an amplification or memory-exhaustion primitive.
type portUnreachableSender struct {
	writer *tunWriter
	now    func() time.Time
	mu     sync.Mutex
	last   map[flowKey]time.Time
}

func newPortUnreachableSender(writer *tunWriter) *portUnreachableSender {
	return &portUnreachableSender{
		writer: writer,
		now:    time.Now,
		last:   make(map[flowKey]time.Time),
	}
}

func (s *portUnreachableSender) send(p parsedPacket) bool {
	if s == nil || s.writer == nil || p.Protocol != protoUDP || !p.HasPorts || len(p.UDP.Payload) == 0 {
		return false
	}
	if p.Version != 4 && p.Version != 6 {
		return false
	}
	if p.Version == 4 && (!p.Src.Is4() || !p.Dst.Is4()) {
		return false
	}
	if p.Version == 6 && (!p.Src.Is6() || !p.Dst.Is6()) {
		return false
	}
	if !s.allow(keyFromPacket(p), s.now()) {
		return false
	}
	packet := buildPortUnreachable(p)
	if len(packet) == 0 {
		return false
	}
	return s.writer.send(packet)
}

func (s *portUnreachableSender) allow(key flowKey, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.last[key]; ok && now.Sub(last) < portUnreachableInterval {
		return false
	}
	if len(s.last) >= portUnreachableMaxFlows {
		for candidate, seen := range s.last {
			if now.Sub(seen) >= portUnreachableInterval {
				delete(s.last, candidate)
			}
		}
		if len(s.last) >= portUnreachableMaxFlows {
			return false
		}
	}
	s.last[key] = now
	return true
}

func buildPortUnreachable(p parsedPacket) []byte {
	if p.Protocol != protoUDP || !p.HasPorts || p.Version != 4 && p.Version != 6 {
		return nil
	}
	// The ICMP payload quotes only the original IP header and UDP header. No application payload is
	// reflected, which keeps the refusal bounded and avoids data amplification.
	quote := buildUDPPacket(p.Version, p.Src, p.Dst, p.SrcPort, p.DstPort, nil)
	if len(quote) == 0 {
		return nil
	}
	ipHeaderLen := 20
	proto := uint8(protoICMPv4)
	icmpType := byte(3) // Destination Unreachable
	icmpCode := byte(3) // Port Unreachable
	if p.Version == 6 {
		ipHeaderLen = 40
		proto = uint8(protoICMPv6)
		icmpType = 1 // Destination Unreachable
		icmpCode = 4 // Port Unreachable
	}
	icmpLen := 8 + len(quote)
	out := make([]byte, ipHeaderLen+icmpLen)
	// ICMP is sent by the blocked remote address back to the local application.
	fillIPHeader(out, p.Version, p.Dst, p.Src, proto, icmpLen)
	off := ipHeaderLen
	out[off] = icmpType
	out[off+1] = icmpCode
	copy(out[off+8:], quote)
	var cs uint16
	if p.Version == 4 {
		cs = checksum(out[off:], 0)
	} else {
		cs = checksum(out[off:], pseudoSeed(p.Dst, p.Src, protoICMPv6, icmpLen))
	}
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(out[off+2:off+4], cs)
	return out
}
