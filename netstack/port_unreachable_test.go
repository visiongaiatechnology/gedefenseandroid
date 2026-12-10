package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestBuildPortUnreachableIPv4QuotesOnlyHeaders(t *testing.T) {
	p := parsedPacket{
		Version:  4,
		Protocol: protoUDP,
		Src:      netip.MustParseAddr("10.0.0.2"),
		Dst:      netip.MustParseAddr("203.0.113.9"),
		SrcPort:  41000,
		DstPort:  443,
		HasPorts: true,
		UDP:      udpDatagram{Payload: []byte{0xc0, 0x00, 0x00, 0x00}},
	}
	out := buildPortUnreachable(p)
	if len(out) != 56 {
		t.Fatalf("unexpected IPv4 ICMP length: %d", len(out))
	}
	parsed, err := parsePacket(out)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Protocol != protoICMPv4 || parsed.Version != 4 {
		t.Fatalf("unexpected protocol/version: %d/%d", parsed.Protocol, parsed.Version)
	}
	if parsed.Src != p.Dst || parsed.Dst != p.Src {
		t.Fatalf("ICMP addresses not reversed: %s -> %s", parsed.Src, parsed.Dst)
	}
	udpPorts := out[48:52]
	if binary.BigEndian.Uint16(udpPorts[0:2]) != p.SrcPort || binary.BigEndian.Uint16(udpPorts[2:4]) != p.DstPort {
		t.Fatalf("quoted UDP ports wrong: %x", udpPorts)
	}
	if out[20] != 3 || out[21] != 3 {
		t.Fatalf("unexpected ICMPv4 type/code: %d/%d", out[20], out[21])
	}
}

func TestBuildPortUnreachableIPv6QuotesOnlyHeaders(t *testing.T) {
	p := parsedPacket{
		Version:  6,
		Protocol: protoUDP,
		Src:      netip.MustParseAddr("fd00::2"),
		Dst:      netip.MustParseAddr("2001:db8::9"),
		SrcPort:  41000,
		DstPort:  443,
		HasPorts: true,
		UDP:      udpDatagram{Payload: []byte{0xc0, 0x00, 0x00, 0x00}},
	}
	out := buildPortUnreachable(p)
	if len(out) != 96 {
		t.Fatalf("unexpected IPv6 ICMP length: %d", len(out))
	}
	parsed, err := parsePacket(out)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Protocol != protoICMPv6 || parsed.Version != 6 {
		t.Fatalf("unexpected protocol/version: %d/%d", parsed.Protocol, parsed.Version)
	}
	if parsed.Src != p.Dst || parsed.Dst != p.Src {
		t.Fatalf("ICMP addresses not reversed: %s -> %s", parsed.Src, parsed.Dst)
	}
	udpPorts := out[88:92]
	if binary.BigEndian.Uint16(udpPorts[0:2]) != p.SrcPort || binary.BigEndian.Uint16(udpPorts[2:4]) != p.DstPort {
		t.Fatalf("quoted UDP ports wrong: %x", udpPorts)
	}
	if out[40] != 1 || out[41] != 4 {
		t.Fatalf("unexpected ICMPv6 type/code: %d/%d", out[40], out[41])
	}
}

func TestPortUnreachableIsRateCappedPerFlow(t *testing.T) {
	s := newPortUnreachableSender(nil)
	now := time.Unix(100, 0)
	if !s.allow(flowKey{Protocol: protoUDP, SrcPort: 1, DstPort: 443}, now) {
		t.Fatal("first refusal should be allowed")
	}
	if s.allow(flowKey{Protocol: protoUDP, SrcPort: 1, DstPort: 443}, now.Add(500*time.Millisecond)) {
		t.Fatal("second refusal inside the interval must be suppressed")
	}
	if !s.allow(flowKey{Protocol: protoUDP, SrcPort: 1, DstPort: 443}, now.Add(time.Second)) {
		t.Fatal("refusal must be allowed after the interval")
	}
	if !s.allow(flowKey{Protocol: protoUDP, SrcPort: 2, DstPort: 443}, now.Add(time.Second)) {
		t.Fatal("a different flow must have its own budget")
	}
}

func TestPortUnreachableRejectsNonUDPAndEmptyPayload(t *testing.T) {
	base := parsedPacket{
		Version:  4,
		Protocol: protoUDP,
		Src:      netip.MustParseAddr("10.0.0.2"),
		Dst:      netip.MustParseAddr("203.0.113.9"),
		SrcPort:  41000,
		DstPort:  443,
		HasPorts: true,
		UDP:      udpDatagram{Payload: []byte{0xc0}},
	}
	if out := buildPortUnreachable(parsedPacket{Version: 4, Protocol: protoTCP, HasPorts: true}); out != nil {
		t.Fatal("TCP must never produce a UDP port-unreachable")
	}
	empty := base
	empty.UDP = udpDatagram{}
	if s := newPortUnreachableSender(nil); s.send(empty) {
		t.Fatal("empty UDP payload must not produce a refusal")
	}
}
