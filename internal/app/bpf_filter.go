// bpf_filter.go
//
// Socket-level classic BPF filter for the AF_PACKET monitor socket.
// Frames rejected here never leave the kernel: they don't hit the
// TPACKET_V3 ring, don't cost a pcapng write, and don't wake the Pi
// Zero's single ARM11 core. On a busy channel ACK/RTS/CTS/Block-Ack
// and Null-data keepalives are the bulk of the air, so this is the
// cheapest CPU saving available.
//
// # WHAT THE PACKET LOOKS LIKE TO BPF
//
// On a monitor-mode interface (ARPHRD_IEEE80211_RADIOTAP, type 803)
// the packet handed to the filter starts at the radiotap header, not
// at the 802.11 header. The radiotap length is a *little-endian* u16
// at offset 2, but classic BPF loads are big-endian, so the length
// is rebuilt byte by byte (same trick libpcap emits for
// "wlan type ctl"):
//
//	ldb [3]; lsh #8; tax; ldb [2]; or x; tax    ; X = radiotap len
//
// After that, `ldb [x+0]` reads the first 802.11 Frame Control byte:
//
//	bits 0-1 version | bits 2-3 type | bits 4-7 subtype
//
// Masking with 0xFC drops the version bits, so a frame is identified
// by (type<<2 | subtype<<4):
//
//	ACK 0xD4, RTS 0xB4, CTS 0xC4, Block-Ack 0x94, Block-Ack-Req 0x84,
//	Null 0x48, QoS-Null 0xC8
//
// PROGRAM SHAPE (each block only emitted if enabled in the config)
//
//	radiotap version != 0            -> drop
//	X = radiotap length; < 8         -> drop
//	(len - X) < MinDot11Len          -> drop   ; too short / fragment
//	fc0 & 0xFC in {drop list}        -> drop
//	accept (snaplen 262144)
//
// Any out-of-bounds load makes the kernel return 0 (drop), so a
// radiotap length larger than the packet is rejected for free.
//
// RUNTIME CHANGES: SO_ATTACH_FILTER on a socket that already has a
// filter replaces it atomically, so the LCD UI can call attachFilter
// again with a new FilterConfig while capturing, no restart needed.
//
// NOTE: written without a Go toolchain in the authoring sandbox.
// bpf_filter_test.go contains a tiny BPF interpreter and checks the
// generated program against synthetic frames; run `go test` once on
// the dev machine before trusting it. The only x/sys symbols used are
// unix.SockFilter, unix.SockFprog and unix.SetsockoptSockFprog.
package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Classic BPF opcode pieces (linux/filter.h). Defined locally, same
// policy as ring.go: stable ABI numbers, no dependency on how x/sys
// happens to name them.
const (
	bpfLD   = 0x00
	bpfALU  = 0x04
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfMISC = 0x07

	bpfW = 0x00
	bpfB = 0x10

	bpfABS = 0x20
	bpfIND = 0x40
	bpfLEN = 0x80

	bpfSUB = 0x10
	bpfOR  = 0x40
	bpfAND = 0x50
	bpfLSH = 0x60

	bpfJEQ = 0x10
	bpfJGE = 0x30

	bpfK = 0x00
	bpfX = 0x08

	bpfTAX = 0x00
)

const (
	frameTypeCtrl = 0x01

	arphrdIEEE80211Radiotap = 803

	// bpfSnapLen is what an accepted packet returns: the max bytes to
	// pass up. Large enough for A-MSDU frames.
	bpfSnapLen = 262144

	minRadiotapLen = 8
)

// fc0 builds the masked first Frame Control byte for type/subtype.
func fc0(ftype, subtype uint32) uint32 { return ftype<<2 | subtype<<4 }

// FilterConfig selects what the kernel filter throws away. The zero
// value filters nothing. Fields map 1:1 to future LCD toggles.
type FilterConfig struct {
	DropAck      bool // control: ACK
	DropRTS      bool // control: RTS
	DropCTS      bool // control: CTS
	DropBlockAck bool // control: Block-Ack and Block-Ack-Request
	DropNullData bool // data: Null and QoS-Null (keepalives)

	// MinDot11Len drops frames whose 802.11 part (packet length minus
	// radiotap length) is shorter than this. 24 is the smallest valid
	// management / 3-address data header, so anything shorter that is
	// not a control frame is a truncated fragment. 0 disables. With
	// the FCS-at-end radiotap flag the frame carries 4 extra bytes,
	// which only lets a few 22..23-byte runts through — harmless.
	//
	// NOTE: 24 also removes every control frame shorter than that
	// (ACK 10, CTS 10, RTS 16, PS-Poll 16, CF-End 16). Lower it (or
	// set 0) if PS-Poll/CF-End should stay visible. Block-Ack is
	// 32 bytes, so it relies on DropBlockAck, not on MinDot11Len.
	MinDot11Len int
}

func (c FilterConfig) isNoop() bool {
	return !c.DropAck && !c.DropRTS && !c.DropCTS && !c.DropBlockAck &&
		!c.DropNullData && c.MinDot11Len <= 0
}

func (c FilterConfig) String() string {
	if c.isNoop() {
		return "off"
	}
	var parts []string
	if c.DropAck {
		parts = append(parts, "ack")
	}
	if c.DropRTS {
		parts = append(parts, "rts")
	}
	if c.DropCTS {
		parts = append(parts, "cts")
	}
	if c.DropBlockAck {
		parts = append(parts, "blockack")
	}
	if c.DropNullData {
		parts = append(parts, "null")
	}
	s := "drop=" + strings.Join(parts, ",")
	if len(parts) == 0 {
		s = "drop=none"
	}
	if c.MinDot11Len > 0 {
		s += fmt.Sprintf(" minlen=%d", c.MinDot11Len)
	}
	return s
}

// dropValues returns the masked fc0 values to reject.
func (c FilterConfig) dropValues() []uint32 {
	var v []uint32
	if c.DropAck {
		v = append(v, fc0(frameTypeCtrl, 0xD))
	}
	if c.DropRTS {
		v = append(v, fc0(frameTypeCtrl, 0xB))
	}
	if c.DropCTS {
		v = append(v, fc0(frameTypeCtrl, 0xC))
	}
	if c.DropBlockAck {
		v = append(v, fc0(frameTypeCtrl, 0x9), fc0(frameTypeCtrl, 0x8)) // BA, BAR
	}
	if c.DropNullData {
		v = append(v, fc0(frameTypeData, 0x4), fc0(frameTypeData, 0xC)) // Null, QoS-Null
	}
	return v
}

// parseFilterFlags turns "-drop ack,rts,..." and "-minlen N" into a
// FilterConfig. Tokens: ack rts cts blockack (alias ba) null (alias
// nulldata), plus "all" and "none".
func parseFilterFlags(drop string, minLen int) (FilterConfig, error) {
	cfg := FilterConfig{MinDot11Len: minLen}
	if minLen < 0 {
		return cfg, fmt.Errorf("-minlen must be >= 0, got %d", minLen)
	}
	for _, tok := range strings.Split(drop, ",") {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "":
		case "none":
		case "all":
			cfg.DropAck, cfg.DropRTS, cfg.DropCTS = true, true, true
			cfg.DropBlockAck, cfg.DropNullData = true, true
		case "ack":
			cfg.DropAck = true
		case "rts":
			cfg.DropRTS = true
		case "cts":
			cfg.DropCTS = true
		case "blockack", "ba":
			cfg.DropBlockAck = true
		case "null", "nulldata":
			cfg.DropNullData = true
		default:
			return cfg, fmt.Errorf("unknown -drop token %q (valid: ack,rts,cts,blockack,null,all,none)", tok)
		}
	}
	return cfg, nil
}

// bpfProg is a tiny assembler with forward labels, so jump offsets
// are never counted by hand.
type bpfProg struct {
	insns  []unix.SockFilter
	labels map[string]int
	fixups []bpfFixup
}

type bpfFixup struct {
	idx    int
	jt, jf string // "" = fall through to the next instruction
}

func newBPFProg() *bpfProg { return &bpfProg{labels: map[string]int{}} }

func (p *bpfProg) emit(code uint16, k uint32) {
	p.insns = append(p.insns, unix.SockFilter{Code: code, K: k})
}

func (p *bpfProg) jump(code uint16, k uint32, jt, jf string) {
	p.fixups = append(p.fixups, bpfFixup{idx: len(p.insns), jt: jt, jf: jf})
	p.emit(code, k)
}

func (p *bpfProg) label(name string) { p.labels[name] = len(p.insns) }

func (p *bpfProg) assemble() ([]unix.SockFilter, error) {
	resolve := func(from int, name string) (uint8, error) {
		if name == "" {
			return 0, nil
		}
		target, ok := p.labels[name]
		if !ok {
			return 0, fmt.Errorf("undefined label %q", name)
		}
		off := target - (from + 1)
		if off < 0 || off > 255 {
			return 0, fmt.Errorf("jump to %q out of range (%d)", name, off)
		}
		return uint8(off), nil
	}
	for _, f := range p.fixups {
		jt, err := resolve(f.idx, f.jt)
		if err != nil {
			return nil, err
		}
		jf, err := resolve(f.idx, f.jf)
		if err != nil {
			return nil, err
		}
		p.insns[f.idx].Jt = jt
		p.insns[f.idx].Jf = jf
	}
	return p.insns, nil
}

// buildFilterProgram compiles cfg into a classic BPF program.
func buildFilterProgram(cfg FilterConfig) ([]unix.SockFilter, error) {
	p := newBPFProg()

	// Radiotap version must be 0.
	p.emit(bpfLD|bpfB|bpfABS, 0)
	p.jump(bpfJMP|bpfJEQ|bpfK, 0, "", "drop")

	// X = radiotap length (LE u16 at offset 2), A keeps the same value.
	p.emit(bpfLD|bpfB|bpfABS, 3)
	p.emit(bpfALU|bpfLSH|bpfK, 8)
	p.emit(bpfMISC|bpfTAX, 0)
	p.emit(bpfLD|bpfB|bpfABS, 2)
	p.emit(bpfALU|bpfOR|bpfX, 0)
	p.emit(bpfMISC|bpfTAX, 0)
	p.jump(bpfJMP|bpfJGE|bpfK, minRadiotapLen, "", "drop")

	// 802.11 part shorter than MinDot11Len -> drop. If X > len the
	// subtraction wraps to a huge value and passes here, but the
	// fc0 load below is then out of bounds and the kernel drops it.
	if cfg.MinDot11Len > 0 {
		p.emit(bpfLD|bpfW|bpfLEN, 0)
		p.emit(bpfALU|bpfSUB|bpfX, 0)
		p.jump(bpfJMP|bpfJGE|bpfK, uint32(cfg.MinDot11Len), "", "drop")
	}

	// Frame Control byte 0 against the drop list.
	if drops := cfg.dropValues(); len(drops) > 0 {
		p.emit(bpfLD|bpfB|bpfIND, 0)
		p.emit(bpfALU|bpfAND|bpfK, 0xFC)
		for _, v := range drops {
			p.jump(bpfJMP|bpfJEQ|bpfK, v, "drop", "")
		}
	}

	p.emit(bpfRET|bpfK, bpfSnapLen) // accept
	p.label("drop")
	p.emit(bpfRET|bpfK, 0)

	return p.assemble()
}

// attachFilter compiles cfg and installs it on fd, replacing any
// previous filter. A no-op config detaches instead.
func attachFilter(fd int, cfg FilterConfig) error {
	if cfg.isNoop() {
		return detachFilter(fd)
	}
	prog, err := buildFilterProgram(cfg)
	if err != nil {
		return fmt.Errorf("build BPF: %w", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fmt.Errorf("SO_ATTACH_FILTER: %w", err)
	}
	return nil
}

// detachFilter removes any socket filter. ENOENT (none attached) is
// not an error.
func detachFilter(fd int) error {
	err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0)
	if err != nil && err != unix.ENOENT {
		return fmt.Errorf("SO_DETACH_FILTER: %w", err)
	}
	return nil
}

// ifaceIsRadiotap reports whether the interface delivers radiotap
// framing. The filter's offsets assume it; on any other link type
// they'd read garbage, so main skips the filter in that case.
func ifaceIsRadiotap(name string) (bool, error) {
	b, err := os.ReadFile("/sys/class/net/" + name + "/type")
	if err != nil {
		return false, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return false, err
	}
	return n == arphrdIEEE80211Radiotap, nil
}
