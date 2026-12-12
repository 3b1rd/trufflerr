package app

import (
	"encoding/binary"
	"testing"
)

func makeRingPacket(block []byte, offset int, next uint32, payload []byte) {
	binary.LittleEndian.PutUint32(block[offset:offset+4], next)
	binary.LittleEndian.PutUint32(block[offset+12:offset+16], uint32(len(payload)))
	binary.LittleEndian.PutUint16(block[offset+24:offset+26], tpacket3MACMin)
	copy(block[offset+tpacket3MACMin:], payload)
}

func TestReadOnePacketReturnsCapturedBytes(t *testing.T) {
	block := make([]byte, 256)
	payload := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	makeRingPacket(block, 48, 80, payload)

	got, next, ok := readOnePacket(block, 48)
	if !ok {
		t.Fatal("valid ring packet was rejected")
	}
	if next != 80 {
		t.Fatalf("next offset = %d, want 80", next)
	}
	if string(got) != string(payload) {
		t.Fatalf("captured bytes = %x, want %x", got, payload)
	}
}

func TestReadOnePacketRejectsInvalidOffsetsAndLengths(t *testing.T) {
	tests := []struct {
		name   string
		offset int
		mutate func([]byte)
	}{
		{
			name:   "negative packet offset",
			offset: -1,
		},
		{
			name: "short mac offset",
			mutate: func(block []byte) {
				binary.LittleEndian.PutUint16(block[48+24:48+26], 8)
			},
		},
		{
			name: "payload extends beyond block",
			mutate: func(block []byte) {
				binary.LittleEndian.PutUint32(block[48+12:48+16], 0xffffffff)
			},
		},
		{
			name: "next offset overlaps packet bytes",
			mutate: func(block []byte) {
				binary.LittleEndian.PutUint32(block[48:52], 16)
			},
		},
		{
			name: "next offset leaves block",
			mutate: func(block []byte) {
				binary.LittleEndian.PutUint32(block[48:52], 300)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			block := make([]byte, 256)
			makeRingPacket(block, 48, 80, []byte{1, 2, 3, 4})
			if tc.mutate != nil {
				tc.mutate(block)
			}
			offset := tc.offset
			if offset == 0 {
				offset = 48
			}
			_, _, ok := readOnePacket(block, offset)
			if ok {
				t.Fatal("malformed ring packet was accepted")
			}
		})
	}
}

func TestReadOnePacketAllowsZeroNextOffsetForLastPacket(t *testing.T) {
	block := make([]byte, 128)
	payload := []byte{9, 8, 7}
	makeRingPacket(block, 32, 0, payload)
	got, next, ok := readOnePacket(block, 32)
	if !ok || next != 0 || string(got) != string(payload) {
		t.Fatalf("last packet parse = %x, next=%d, ok=%v", got, next, ok)
	}
}

func TestBlockStatusUsesAtomicWordAtTPacketOffset(t *testing.T) {
	block := make([]byte, 64)
	storeBlockStatus(block, tpStatusUser)
	if got := loadBlockStatus(block); got != tpStatusUser {
		t.Fatalf("block status = %#x, want %#x", got, tpStatusUser)
	}
	storeBlockStatus(block, 0)
	if got := loadBlockStatus(block); got != 0 {
		t.Fatalf("retired block status = %#x, want zero", got)
	}
}

func TestPacketSocketStatsAccumulateAcrossKernelReads(t *testing.T) {
	resetCaptureDiagnostics()
	accumulatePacketSocketStats(packetSocketStats{Packets: 10, Drops: 2, Freezes: 1})
	accumulatePacketSocketStats(packetSocketStats{Packets: 7, Drops: 3, Freezes: 2})
	got := captureDiagnosticsSnapshot()
	if got.KernelPackets != 17 || got.KernelDrops != 5 || got.KernelQueueFreezes != 3 {
		t.Fatalf("cumulative socket stats = %+v", got)
	}
}
