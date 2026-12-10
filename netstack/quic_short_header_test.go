package main

import "testing"

func TestUnassociatedQUICShortHeaderDetection(t *testing.T) {
	base := parsedPacket{
		Protocol: protoUDP,
		HasPorts: true,
		DstPort:  443,
		UDP:      udpDatagram{Payload: []byte{0x00}},
	}
	if !isUnassociatedQUICShortHeader(base) {
		t.Fatal("expected short-header UDP/443 to be rejected before flow creation")
	}
	initial := base
	initial.UDP = udpDatagram{Payload: []byte{0xc0, 0x00, 0x00, 0x00}}
	if isUnassociatedQUICShortHeader(initial) {
		t.Fatal("QUIC Initial must be allowed to create a flow")
	}
	longHeader := base
	longHeader.UDP = udpDatagram{Payload: []byte{0x80}}
	if isUnassociatedQUICShortHeader(longHeader) {
		t.Fatal("long-header QUIC must not be treated as a short header")
	}
	otherPort := base
	otherPort.DstPort = 80
	if isUnassociatedQUICShortHeader(otherPort) {
		t.Fatal("non-443 UDP must not be classified as QUIC")
	}
	empty := base
	empty.UDP = udpDatagram{}
	if isUnassociatedQUICShortHeader(empty) {
		t.Fatal("empty UDP payload must not be classified as QUIC")
	}
}
