package main

// isUnassociatedQUICShortHeader identifies a UDP/443 datagram whose first byte has the QUIC header
// form bit clear. Such a datagram cannot establish a new QUIC connection without a prior Initial;
// it must not consume a new-flow slot or fan out into a fresh upstream socket.
func isUnassociatedQUICShortHeader(p parsedPacket) bool {
	return p.Protocol == protoUDP &&
		p.HasPorts &&
		p.DstPort == 443 &&
		len(p.UDP.Payload) > 0 &&
		p.UDP.Payload[0]&0x80 == 0
}
