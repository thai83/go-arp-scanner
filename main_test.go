//go:build linux

package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

func sampleRequest() arpPacket {
	return arpPacket{
		HType: hwTypeEthernet,
		PType: etherTypeIPv4,
		HLen: 6,
		PLen: 4,
		Operation: arpOpRequest,
		SenderMAC: [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		SenderIP: [4]byte{192, 168, 1, 10},
		TargetMAC: [6]byte{},
		TargetIP: [4]byte{192, 168, 1, 1},
	}
}

// Marshal then parse must return the identical packet.
func TestARPPacketRoundTrip(t *testing.T) {
	tests:= []struct {
		name string
		pkt arpPacket
	}{
		{"request", sampleRequest()},
		{"reply", arpPacket{
			HType: hwTypeEthernet,
			PType: etherTypeIPv4,
			HLen: 6,
			PLen: 4,
			Operation: arpOpReply,
			SenderMAC: [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01},
			SenderIP: [4]byte{10, 0, 0, 5},
			TargetMAC: [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			TargetIP: [4]byte{10, 0, 0, 9},
		}},
		{"all zero", arpPacket{}},
		{"all ones", arpPacket{
			HType: 0xffff, PType: 0xffff, HLen: 0xff, PLen: 0xff, Operation: 0xffff,
			SenderMAC: broadcastMAC, SenderIP: [4]byte{255, 255, 255, 255},
			TargetMAC: broadcastMAC, TargetIP: [4]byte{255, 255, 255, 255},
		}},
	}

	for _, tt:= range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf:= tt.pkt.marshal()
			if len(buf)!= arpPayloadLen {
				t.Fatalf("marshal length = %d, want %d", len(buf), arpPayloadLen)
			}
			got, err:= parseARPPacket(buf)
			if err!= nil {
				t.Fatalf("parseARPPacket returned error: %v", err)
			}
			if got!= tt.pkt {
				t.Errorf("round trip mismatch:\n got %+v\n want %+v", got, tt.pkt)
			}
		})
	}
}

// Check the wire format byte by byte (big-endian fields, field offsets).
func TestARPPacketWireFormat(t *testing.T) {
	buf:= sampleRequest().marshal()

	if got:= binary.BigEndian.Uint16(buf[0:2]); got!= hwTypeEthernet {
		t.Errorf("HType = %#x, want %#x", got, hwTypeEthernet)
	}
	if got:= binary.BigEndian.Uint16(buf[2:4]); got!= etherTypeIPv4 {
		t.Errorf("PType = %#x, want %#x", got, etherTypeIPv4)
	}
	if buf[4]!= 6 || buf[5]!= 4 {
		t.Errorf("HLen/PLen = %d/%d, want 6/4", buf[4], buf[5])
	}
	if got:= binary.BigEndian.Uint16(buf[6:8]); got!= arpOpRequest {
		t.Errorf("Operation = %d, want %d", got, arpOpRequest)
	}
	if want:= []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}; string(buf[8:14])!= string(want) {
		t.Errorf("SenderMAC = % x, want % x", buf[8:14], want)
	}
	if want:= []byte{192, 168, 1, 10}; string(buf[14:18])!= string(want) {
		t.Errorf("SenderIP = %v, want %v", buf[14:18], want)
	}
	if want:= make([]byte, 6); string(buf[18:24])!= string(want) {
		t.Errorf("TargetMAC = % x, want zeros", buf[18:24])
	}
	if want:= []byte{192, 168, 1, 1}; string(buf[24:28])!= string(want) {
		t.Errorf("TargetIP = %v, want %v", buf[24:28], want)
	}
}

// Buffers shorter than a full ARP payload must return an error.
func TestParseARPPacketShortBuffer(t *testing.T) {
	full:= sampleRequest().marshal()

	tests:= []struct {
		name string
		buf []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"one byte", full[:1]},
		{"half", full[:arpPayloadLen/2]},
		{"one byte short", full[:arpPayloadLen-1]},
	}

	for _, tt:= range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err:= parseARPPacket(tt.buf)
			if err == nil {
				t.Fatalf("expected an error for %d-byte buffer, got packet %+v", len(tt.buf), got)
			}
			if got!= (arpPacket{}) {
				t.Errorf("expected zero-value packet on error, got %+v", got)
			}
			if!strings.Contains(err.Error(), "short ARP payload") {
				t.Errorf("error = %q, want it to mention a short ARP payload", err)
			}
		})
	}
}

// Extra trailing bytes (Ethernet padding) must be accepted and ignored.
func TestParseARPPacketLongBuffer(t *testing.T) {
	want:= sampleRequest()
	buf:= append(want.marshal(), make([]byte, 18)...) // pad to 46 bytes

	got, err:= parseARPPacket(buf)
	if err!= nil {
		t.Fatalf("unexpected error for padded buffer: %v", err)
	}
	if got!= want {
		t.Errorf("padded parse mismatch:\n got %+v\n want %+v", got, want)
	}
}

// Exactly the minimum length must parse successfully.
func TestParseARPPacketExactLength(t *testing.T) {
	buf:= sampleRequest().marshal()
	if _, err:= parseARPPacket(buf[:arpPayloadLen]); err!= nil {
		t.Fatalf("exact-length buffer returned error: %v", err)
	}
}

// Parsing must copy the data: changing the input afterwards can't alter the result.
func TestParseARPPacketDoesNotAliasInput(t *testing.T) {
	buf:= sampleRequest().marshal()
	got, err:= parseARPPacket(buf)
	if err!= nil {
		t.Fatal(err)
	}
	snapshot:= got
	for i:= range buf {
		buf[i] = 0xAA
	}
	if got!= snapshot {
		t.Errorf("parsed packet changed after input was modified: %+v", got)
	}
}