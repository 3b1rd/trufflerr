package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// pcapngBlock serializes one block in the given byte order.
func pcapngBlock(order binary.ByteOrder, typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	total := uint32(12 + len(body))
	b := make([]byte, 8, total)
	order.PutUint32(b[0:4], typ)
	order.PutUint32(b[4:8], total)
	b = append(b, body...)
	tail := make([]byte, 4)
	order.PutUint32(tail, total)
	return append(b, tail...)
}

func testSHB(order binary.ByteOrder) []byte {
	body := make([]byte, 16)
	order.PutUint32(body[0:4], byteOrderMagic)
	order.PutUint16(body[4:6], 1)
	for i := 8; i < 16; i++ {
		body[i] = 0xff
	}
	return pcapngBlock(order, blockTypeSHB, body)
}

func testIDB(order binary.ByteOrder, linkType uint16, tsresol *byte) []byte {
	body := make([]byte, 8)
	order.PutUint16(body[0:2], linkType)
	if tsresol != nil {
		opt := make([]byte, 4)
		order.PutUint16(opt[0:2], pcapngOptTSResol)
		order.PutUint16(opt[2:4], 1)
		body = append(body, opt...)
		body = append(body, *tsresol, 0, 0, 0)
		body = append(body, 0, 0, 0, 0) // opt_endofopt
	}
	return pcapngBlock(order, blockTypeIDB, body)
}

func testEPB(order binary.ByteOrder, iface uint32, ticks uint64, data []byte) []byte {
	body := make([]byte, 20, 20+len(data)+3)
	order.PutUint32(body[0:4], iface)
	order.PutUint32(body[4:8], uint32(ticks>>32))
	order.PutUint32(body[8:12], uint32(ticks))
	order.PutUint32(body[12:16], uint32(len(data)))
	order.PutUint32(body[16:20], uint32(len(data)))
	return pcapngBlock(order, blockTypeEPB, append(body, data...))
}

func TestReaderRoundTripsOurWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.pcapng")
	w, err := NewPcapNGWriterWithLinkType(path, linkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 12, 12, 10, 0, 0, 123456000, time.UTC)
	frames := [][]byte{testEthernetIPv4Frame(6, 1000, 80, 0), {1, 2, 3}, {}}
	for i, f := range frames {
		if err := w.WritePacket(stamp.Add(time.Duration(i)*time.Second), f); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(path)
	defer f.Close()
	r := newPcapngReader(f)
	for i, want := range frames {
		p, err := r.Next()
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(p.Data, want) || p.LinkType != linkTypeEthernet {
			t.Fatalf("packet %d mismatch: %v link %d", i, p.Data, p.LinkType)
		}
		if !p.Time.Equal(stamp.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("packet %d time = %v", i, p.Time)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestReaderBigEndianAndNanosecondResolution(t *testing.T) {
	be := binary.BigEndian
	nano := byte(9)
	var file []byte
	file = append(file, testSHB(be)...)
	file = append(file, testIDB(be, linkTypeEthernet, &nano)...)
	ns := uint64(1_800_000_000)*1_000_000_000 + 5
	file = append(file, testEPB(be, 0, ns, []byte{0xde, 0xad, 0xbe, 0xef, 0x01})...)

	r := newPcapngReader(bytes.NewReader(file))
	p, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Data, []byte{0xde, 0xad, 0xbe, 0xef, 0x01}) {
		t.Fatalf("data = %x (padding must not leak into the packet)", p.Data)
	}
	if p.Time.Unix() != 1_800_000_000 || p.Time.Nanosecond() != 5 {
		t.Fatalf("time = %v, want ns precision", p.Time)
	}
}

func TestReaderBinaryTimestampResolution(t *testing.T) {
	if got := tsTicksPerSecond(6); got != 1_000_000 {
		t.Errorf("10^-6 => %d ticks/s", got)
	}
	if got := tsTicksPerSecond(0x80 | 10); got != 1024 {
		t.Errorf("2^-10 => %d ticks/s", got)
	}
	if tsTicksPerSecond(25) != 0 || tsTicksPerSecond(0x80|64) != 0 {
		t.Error("unrepresentable resolutions must be rejected")
	}
	// 1.5 s at 2^-10 resolution.
	if got := packetTime(1536, 1024); got.Unix() != 1 || got.Nanosecond() != 500_000_000 {
		t.Errorf("binary-resolution time = %v", got)
	}
}

func TestReaderMultipleSectionsAndInterfaces(t *testing.T) {
	le := binary.LittleEndian
	var file []byte
	file = append(file, testSHB(le)...)
	file = append(file, testIDB(le, linkTypeEthernet, nil)...)
	file = append(file, testIDB(le, linkTypeIEEE80211Radiotap, nil)...)
	file = append(file, testEPB(le, 1, 1, []byte{1, 2, 3, 4})...)
	// A second section restarts interface numbering.
	file = append(file, testSHB(le)...)
	file = append(file, testIDB(le, linkTypeEthernet, nil)...)
	file = append(file, testEPB(le, 0, 2, []byte{5, 6, 7, 8})...)

	r := newPcapngReader(bytes.NewReader(file))
	first, err := r.Next()
	if err != nil || first.LinkType != linkTypeIEEE80211Radiotap {
		t.Fatalf("first = %+v, %v", first, err)
	}
	second, err := r.Next()
	if err != nil || second.LinkType != linkTypeEthernet {
		t.Fatalf("second = %+v, %v", second, err)
	}
	// Referencing interface 1 in the new section must now fail cleanly.
	bad := append(append([]byte{}, file...), testEPB(le, 1, 3, []byte{9, 9, 9, 9})...)
	r = newPcapngReader(bytes.NewReader(bad))
	var lastErr error
	for lastErr == nil {
		_, lastErr = r.Next()
	}
	if errors.Is(lastErr, io.EOF) {
		t.Fatal("unknown interface reference must be an error")
	}
}

func TestReaderRejectsCorruptInput(t *testing.T) {
	le := binary.LittleEndian
	good := append(testSHB(le), testIDB(le, linkTypeEthernet, nil)...)
	good = append(good, testEPB(le, 0, 1, []byte{1, 2, 3, 4})...)

	tests := map[string][]byte{
		"not pcapng":        []byte("this is definitely not a capture file"),
		"packet before shb": testEPB(le, 0, 1, []byte{1, 2, 3, 4}),
		"truncated body":    good[:len(good)-6],
		"bad trailer":       append(append([]byte{}, good[:len(good)-4]...), 0, 0, 0, 0),
		"absurd length":     append(append([]byte{}, testSHB(le)...), 0x06, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f),
		"short epb":         append(append([]byte{}, testSHB(le)...), pcapngBlock(le, blockTypeEPB, make([]byte, 8))...),
		"capture len lie": func() []byte {
			b := append(testSHB(le), testIDB(le, linkTypeEthernet, nil)...)
			epb := testEPB(le, 0, 1, []byte{1, 2, 3, 4})
			le.PutUint32(epb[8+12:8+16], 9999) // captured length > block
			return append(b, epb...)
		}(),
	}
	for name, data := range tests {
		r := newPcapngReader(bytes.NewReader(data))
		var err error
		for i := 0; i < 8 && err == nil; i++ {
			_, err = r.Next()
		}
		if err == nil || errors.Is(err, io.EOF) && name != "truncated body" {
			t.Errorf("%s: err = %v, want a format error", name, err)
		}
	}
}

func TestReaderOffsetTracksConsumedBytes(t *testing.T) {
	le := binary.LittleEndian
	file := append(testSHB(le), testIDB(le, linkTypeEthernet, nil)...)
	file = append(file, testEPB(le, 0, 1, []byte{1, 2, 3, 4})...)
	r := newPcapngReader(bytes.NewReader(file))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if r.Offset() != int64(len(file)) {
		t.Fatalf("offset = %d, want %d", r.Offset(), len(file))
	}
}

func FuzzPcapngReader(f *testing.F) {
	le := binary.LittleEndian
	seed := append(testSHB(le), testIDB(le, linkTypeEthernet, nil)...)
	seed = append(seed, testEPB(le, 0, 1, []byte{1, 2, 3, 4})...)
	f.Add(seed)
	f.Add(testSHB(binary.BigEndian))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := newPcapngReader(bytes.NewReader(data))
		for i := 0; i < 1000; i++ {
			if _, err := r.Next(); err != nil {
				return
			}
		}
	})
}
