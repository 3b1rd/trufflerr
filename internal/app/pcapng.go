// pcapng.go
//
// Minimal pcapng writer, hand-rolled, stdlib only — no external
// pcap/gopacket dependency. See monitor_capture.go's header comment
// for why: two earlier attempts at third-party radiotap packages in
// this project hit API mismatches I couldn't verify without a local
// toolchain. For a file format we fully control the writing of
// ourselves, implementing the (well-documented, stable) spec
// directly is more reliable than trusting a remembered library API.
//
// Implements just enough of the pcapng spec (https://pcapng.com/) to
// produce a valid capture file openable in Wireshark: one Section
// Header Block, one Interface Description Block (link type 127 for
// radiotap Wi-Fi, or link type 1 for Ethernet), and one Enhanced
// Packet Block per captured frame. No options are written on any block —
// an empty options section is valid per the spec.

package app

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"time"
)

const (
	blockTypeSHB = 0x0A0D0D0A
	blockTypeIDB = 0x00000001
	blockTypeEPB = 0x00000006

	byteOrderMagic = 0x1A2B3C4D

	linkTypeEthernet          = 1
	linkTypeIEEE80211Radiotap = 127
)

// PcapNGWriter writes pcapng-format capture files. Not safe for
// concurrent use from multiple goroutines without external locking —
// this project only ever writes from the single capture loop.
type PcapNGWriter struct {
	f        *os.File
	w        *bufio.Writer
	linkType uint16
	size     int64
	scratch  [28]byte // reused header/trailer storage: keeps WritePacket allocation-free
}

// NewPcapNGWriter creates path, writes the Section Header Block and
// one Interface Description Block, and returns a writer ready for
// WritePacket calls.
func NewPcapNGWriter(path string) (*PcapNGWriter, error) {
	return NewPcapNGWriterWithLinkType(path, linkTypeIEEE80211Radiotap)
}

// NewPcapNGWriterWithLinkType creates a capture with the selected PCAPNG
// link-layer type. Ethernet uses LINKTYPE_ETHERNET (1); monitor-mode Wi-Fi
// uses LINKTYPE_IEEE802_11_RADIOTAP (127).
func NewPcapNGWriterWithLinkType(path string, linkType uint16) (*PcapNGWriter, error) {
	if linkType != linkTypeEthernet && linkType != linkTypeIEEE80211Radiotap {
		return nil, fmt.Errorf("unsupported pcapng link type %d", linkType)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	pw := &PcapNGWriter{f: f, w: bufio.NewWriter(f), linkType: linkType}

	if err := pw.writeSHB(); err != nil {
		f.Close()
		return nil, err
	}
	if err := pw.writeIDB(linkType); err != nil {
		f.Close()
		return nil, err
	}
	return pw, nil
}

func (pw *PcapNGWriter) writeSHB() error {
	// byte-order magic(4) + major(2) + minor(2) + section length(8, all-ones = unknown)
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body[0:4], byteOrderMagic)
	binary.LittleEndian.PutUint16(body[4:6], 1)
	binary.LittleEndian.PutUint16(body[6:8], 0)
	binary.LittleEndian.PutUint64(body[8:16], 0xFFFFFFFFFFFFFFFF)
	return pw.writeBlock(blockTypeSHB, body)
}

func (pw *PcapNGWriter) writeIDB(linkType uint16) error {
	// link type(2) + reserved(2) + snap len(4, 0 = unlimited)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], linkType)
	binary.LittleEndian.PutUint16(body[2:4], 0)
	binary.LittleEndian.PutUint32(body[4:8], 0)
	return pw.writeBlock(blockTypeIDB, body)
}

// WritePacket writes one Enhanced Packet Block for frame (the complete
// raw link-layer bytes), timestamped at ts, on interface 0 (the only
// interface this writer describes).
func (pw *PcapNGWriter) WritePacket(ts time.Time, frame []byte) error {
	usec := uint64(ts.UnixMicro())
	padded := (len(frame) + 3) &^ 3 // round up to a multiple of 4
	totalLen := uint32(32 + padded)

	// Header (block type, length, interface id, timestamp, lengths) lives on
	// the stack, and padding comes from a shared zero array, so writing a
	// packet performs no heap allocation on the capture hot path.
	hdr := &pw.scratch
	binary.LittleEndian.PutUint32(hdr[0:4], blockTypeEPB)
	binary.LittleEndian.PutUint32(hdr[4:8], totalLen)
	binary.LittleEndian.PutUint32(hdr[8:12], 0) // interface id
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(usec>>32))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(usec&0xFFFFFFFF))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(frame))) // captured length
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(frame))) // original length
	if _, err := pw.w.Write(hdr[:28]); err != nil {
		return err
	}
	if _, err := pw.w.Write(frame); err != nil {
		return err
	}
	pad := pw.scratch[:padded-len(frame)]
	for i := range pad {
		pad[i] = 0
	}
	if _, err := pw.w.Write(pad); err != nil {
		return err
	}
	trailer := pw.scratch[:4]
	binary.LittleEndian.PutUint32(trailer, totalLen)
	if _, err := pw.w.Write(trailer); err != nil {
		return err
	}
	pw.size += int64(totalLen)
	return nil
}

// writeBlock writes a generic pcapng block: type, total length, body,
// then total length again (required by the spec so readers can walk
// a capture file backwards).
func (pw *PcapNGWriter) writeBlock(blockType uint32, body []byte) error {
	totalLen := uint32(12 + len(body)) // type(4) + length(4) + body + length(4)

	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], blockType)
	binary.LittleEndian.PutUint32(hdr[4:8], totalLen)
	if _, err := pw.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := pw.w.Write(body); err != nil {
		return err
	}
	var trailer [4]byte
	binary.LittleEndian.PutUint32(trailer[:], totalLen)
	if _, err := pw.w.Write(trailer[:]); err != nil {
		return err
	}
	pw.size += int64(totalLen)
	return nil
}

func (pw *PcapNGWriter) Size() int64 {
	if pw == nil {
		return 0
	}
	return pw.size
}

// Flush flushes buffered data to disk without closing the file —
// call this periodically so a crash or power loss doesn't lose
// everything written since the last Close.
func (pw *PcapNGWriter) Flush() error {
	if err := pw.w.Flush(); err != nil {
		return err
	}
	return pw.f.Sync()
}

// Close flushes buffered blocks, syncs them to the filesystem, then
// closes the file. The sync is important for a device that may lose
// power without a clean shutdown.
func (pw *PcapNGWriter) Close() error {
	flushErr := pw.Flush()
	closeErr := pw.f.Close()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}
