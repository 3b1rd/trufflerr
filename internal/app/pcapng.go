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
// Header Block, one Interface Description Block (link type 127 =
// DLT_IEEE802_11_RADIOTAP, since every captured frame we write still
// has its radiotap header attached), and one Enhanced Packet Block
// per captured frame. No options are written on any block — an empty
// options section is valid per the spec.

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

	linkTypeIEEE80211Radiotap = 127
)

// PcapNGWriter writes pcapng-format capture files. Not safe for
// concurrent use from multiple goroutines without external locking —
// this project only ever writes from the single capture loop.
type PcapNGWriter struct {
	f *os.File
	w *bufio.Writer
}

// NewPcapNGWriter creates path, writes the Section Header Block and
// one Interface Description Block, and returns a writer ready for
// WritePacket calls.
func NewPcapNGWriter(path string) (*PcapNGWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	pw := &PcapNGWriter{f: f, w: bufio.NewWriter(f)}

	if err := pw.writeSHB(); err != nil {
		f.Close()
		return nil, err
	}
	if err := pw.writeIDB(); err != nil {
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

func (pw *PcapNGWriter) writeIDB() error {
	// link type(2) + reserved(2) + snap len(4, 0 = unlimited)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], linkTypeIEEE80211Radiotap)
	binary.LittleEndian.PutUint16(body[2:4], 0)
	binary.LittleEndian.PutUint32(body[4:8], 0)
	return pw.writeBlock(blockTypeIDB, body)
}

// WritePacket writes one Enhanced Packet Block for frame (the full
// raw capture, radiotap header included), timestamped at ts, on
// interface 0 (the only interface this writer describes).
func (pw *PcapNGWriter) WritePacket(ts time.Time, frame []byte) error {
	usec := uint64(ts.UnixMicro())
	tsHigh := uint32(usec >> 32)
	tsLow := uint32(usec & 0xFFFFFFFF)

	padded := (len(frame) + 3) &^ 3 // round up to a multiple of 4

	body := make([]byte, 20+padded)             // zero-filled, so padding bytes are already correct
	binary.LittleEndian.PutUint32(body[0:4], 0) // interface id
	binary.LittleEndian.PutUint32(body[4:8], tsHigh)
	binary.LittleEndian.PutUint32(body[8:12], tsLow)
	binary.LittleEndian.PutUint32(body[12:16], uint32(len(frame))) // captured length
	binary.LittleEndian.PutUint32(body[16:20], uint32(len(frame))) // original length
	copy(body[20:], frame)

	return pw.writeBlock(blockTypeEPB, body)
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
	_, err := pw.w.Write(trailer[:])
	return err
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
