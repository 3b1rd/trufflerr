package app

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

// pcapngReader is a streaming, allocation-light PCAPNG reader.
//
// It replaces the ad-hoc block loop that used to live in summarizeCapture and
// is the single place that understands the on-disk format when reading:
//
//   - both byte orders (the Section Header Block magic decides, per section);
//   - several sections and several interfaces per file;
//   - the if_tsresol option, so timestamps from foreign tools are correct;
//   - strict bounds checks on every length field (files are untrusted input).
//
// The packet slice returned by Next is only valid until the next call.
type pcapngReader struct {
	r      *bufio.Reader
	order  binary.ByteOrder
	ifaces []pcapngInterface
	buf    []byte // reused block body buffer
	offset int64  // bytes consumed so far (for progress reporting)
	hdr    [8]byte
}

type pcapngInterface struct {
	LinkType uint16
	// ticksPerSec is the timestamp resolution (ticks in one second). Integer
	// arithmetic is essential: nanosecond timestamps (~1.8e18) exceed the 53
	// bits a float64 can represent exactly.
	ticksPerSec uint64
}

// pcapngPacket is one Enhanced Packet Block.
type pcapngPacket struct {
	Time     time.Time
	LinkType uint16
	Data     []byte // captured bytes, valid until the next Next call
	OrigLen  uint32
}

const (
	// maxPcapngBlock bounds a single block. Our own writer never exceeds a
	// 64 KiB frame; 16 MiB leaves headroom for jumbo/foreign captures while
	// keeping a corrupt length field from allocating hundreds of MiB on an
	// ARMv6 board with very little RAM.
	maxPcapngBlock = 16 * 1024 * 1024

	pcapngOptTSResol = 9
	blockTypeSPB     = 0x00000003
)

var (
	errPcapngNotSection = errors.New("pcapng: file does not start with a section header block")
	errPcapngCorrupt    = errors.New("pcapng: corrupt block")
)

func newPcapngReader(r io.Reader) *pcapngReader {
	return &pcapngReader{r: bufio.NewReaderSize(r, 64*1024), buf: make([]byte, 0, 2048)}
}

// Offset returns how many bytes of the stream have been consumed.
func (p *pcapngReader) Offset() int64 { return p.offset }

// Next returns the next packet, or io.EOF when the stream ends cleanly.
// Non-packet blocks (names, statistics, comments...) are skipped.
func (p *pcapngReader) Next() (pcapngPacket, error) {
	for {
		typ, body, err := p.readBlock()
		if err != nil {
			return pcapngPacket{}, err
		}
		switch typ {
		case blockTypeSHB:
			if err := p.startSection(body); err != nil {
				return pcapngPacket{}, err
			}
		case blockTypeIDB:
			if p.order == nil {
				return pcapngPacket{}, errPcapngNotSection
			}
			iface, err := p.parseIDB(body)
			if err != nil {
				return pcapngPacket{}, err
			}
			p.ifaces = append(p.ifaces, iface)
		case blockTypeEPB:
			if p.order == nil {
				return pcapngPacket{}, errPcapngNotSection
			}
			return p.parseEPB(body)
		}
	}
}

// readBlock reads one block and verifies its trailing length. Because the
// byte order is only known after the first SHB, the SHB is detected through
// its palindromic block type, which is identical in both byte orders.
func (p *pcapngReader) readBlock() (uint32, []byte, error) {
	if _, err := io.ReadFull(p.r, p.hdr[:]); err != nil {
		if err == io.EOF {
			return 0, nil, io.EOF
		}
		return 0, nil, fmt.Errorf("pcapng: read block header: %w", err)
	}
	order := p.order
	typeLE := binary.LittleEndian.Uint32(p.hdr[:4])
	if typeLE == blockTypeSHB {
		// Peek at the byte-order magic to learn this section's endianness.
		magic, err := p.r.Peek(4)
		if err != nil {
			return 0, nil, fmt.Errorf("pcapng: read section magic: %w", err)
		}
		switch {
		case binary.LittleEndian.Uint32(magic) == byteOrderMagic:
			order = binary.LittleEndian
		case binary.BigEndian.Uint32(magic) == byteOrderMagic:
			order = binary.BigEndian
		default:
			return 0, nil, errPcapngNotSection
		}
	} else if order == nil {
		return 0, nil, errPcapngNotSection
	}
	blockType := order.Uint32(p.hdr[:4])
	total := order.Uint32(p.hdr[4:8])
	if total < 12 || total%4 != 0 || total > maxPcapngBlock {
		return 0, nil, fmt.Errorf("%w: length %d", errPcapngCorrupt, total)
	}
	n := int(total) - 8
	if cap(p.buf) < n {
		p.buf = make([]byte, n)
	}
	p.buf = p.buf[:n]
	if _, err := io.ReadFull(p.r, p.buf); err != nil {
		return 0, nil, fmt.Errorf("pcapng: truncated block: %w", err)
	}
	if order.Uint32(p.buf[n-4:]) != total {
		return 0, nil, fmt.Errorf("%w: length trailer mismatch", errPcapngCorrupt)
	}
	p.offset += int64(total)
	if blockType == blockTypeSHB {
		p.order = order
	}
	return blockType, p.buf[:n-4], nil
}

// startSection resets per-section state: interface numbering restarts at
// every Section Header Block.
func (p *pcapngReader) startSection(body []byte) error {
	if len(body) < 16 {
		return fmt.Errorf("%w: short section header", errPcapngCorrupt)
	}
	p.ifaces = p.ifaces[:0]
	return nil
}

func (p *pcapngReader) parseIDB(body []byte) (pcapngInterface, error) {
	if len(body) < 8 {
		return pcapngInterface{}, fmt.Errorf("%w: short interface description block", errPcapngCorrupt)
	}
	iface := pcapngInterface{
		LinkType:    p.order.Uint16(body[0:2]),
		ticksPerSec: 1_000_000, // default if_tsresol is 6 => microseconds
	}
	opts := body[8:]
	for len(opts) >= 4 {
		code := p.order.Uint16(opts[0:2])
		length := int(p.order.Uint16(opts[2:4]))
		opts = opts[4:]
		if code == 0 { // opt_endofopt
			break
		}
		padded := (length + 3) &^ 3
		if length > len(opts) {
			break
		}
		if code == pcapngOptTSResol && length >= 1 {
			if tps := tsTicksPerSecond(opts[0]); tps != 0 {
				iface.ticksPerSec = tps
			}
		}
		if padded > len(opts) {
			break
		}
		opts = opts[padded:]
	}
	return iface, nil
}

// tsTicksPerSecond converts an if_tsresol byte to ticks per second. Bit 7
// selects a power of two, otherwise a power of ten. Resolutions that do not
// fit in 64 bits return 0 and the caller keeps the default.
func tsTicksPerSecond(v byte) uint64 {
	exp := uint(v & 0x7f)
	if v&0x80 != 0 {
		if exp > 63 {
			return 0
		}
		return 1 << exp
	}
	if exp > 19 {
		return 0
	}
	tps := uint64(1)
	for i := uint(0); i < exp; i++ {
		tps *= 10
	}
	return tps
}

// packetTime converts raw ticks to a UTC time without losing precision.
func packetTime(ticks, ticksPerSec uint64) time.Time {
	secs := ticks / ticksPerSec
	rem := ticks % ticksPerSec
	var nanos uint64
	if ticksPerSec <= 1_000_000_000 {
		nanos = rem * 1_000_000_000 / ticksPerSec // rem*1e9 < 1e18: no overflow
	} else {
		nanos = uint64(float64(rem) / float64(ticksPerSec) * 1e9)
	}
	if secs > math.MaxInt64/2 {
		return time.Time{}
	}
	return time.Unix(int64(secs), int64(nanos)).UTC()
}

func (p *pcapngReader) parseEPB(body []byte) (pcapngPacket, error) {
	if len(body) < 20 {
		return pcapngPacket{}, fmt.Errorf("%w: short enhanced packet block", errPcapngCorrupt)
	}
	id := p.order.Uint32(body[0:4])
	if int(id) >= len(p.ifaces) {
		return pcapngPacket{}, fmt.Errorf("%w: packet references unknown interface %d", errPcapngCorrupt, id)
	}
	capLen := p.order.Uint32(body[12:16])
	if uint64(capLen) > uint64(len(body)-20) {
		return pcapngPacket{}, fmt.Errorf("%w: captured length %d exceeds block", errPcapngCorrupt, capLen)
	}
	iface := p.ifaces[id]
	ticks := uint64(p.order.Uint32(body[4:8]))<<32 | uint64(p.order.Uint32(body[8:12]))
	return pcapngPacket{
		Time:     packetTime(ticks, iface.ticksPerSec),
		LinkType: iface.LinkType,
		Data:     body[20 : 20+capLen],
		OrigLen:  p.order.Uint32(body[16:20]),
	}, nil
}
