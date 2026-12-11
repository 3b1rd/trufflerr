package app

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// runBPF is a minimal classic-BPF interpreter covering only the
// opcodes bpf_filter.go emits. Returns the accept length (0 = drop).
func runBPF(prog []unix.SockFilter, pkt []byte) uint32 {
	var a, x uint32
	pc := 0
	for pc < len(prog) {
		in := prog[pc]
		pc++
		cls := in.Code & 0x07
		switch cls {
		case bpfLD:
			mode := in.Code & 0xe0
			size := in.Code & 0x18
			switch mode {
			case bpfLEN:
				a = uint32(len(pkt))
			case bpfABS, bpfIND:
				off := int(in.K)
				if mode == bpfIND {
					off += int(x)
				}
				switch size {
				case bpfB:
					if off < 0 || off+1 > len(pkt) {
						return 0
					}
					a = uint32(pkt[off])
				default:
					return 0
				}
			default:
				return 0
			}
		case bpfALU:
			src := in.K
			if in.Code&bpfX != 0 {
				src = x
			}
			switch in.Code & 0xf0 {
			case bpfSUB:
				a -= src
			case bpfOR:
				a |= src
			case bpfAND:
				a &= src
			case bpfLSH:
				a <<= src
			default:
				return 0
			}
		case bpfMISC:
			if in.Code&0xf8 == bpfTAX {
				x = a
			} else {
				a = x
			}
		case bpfJMP:
			switch in.Code & 0xf0 {
			case bpfJEQ:
				if a == in.K {
					pc += int(in.Jt)
				} else {
					pc += int(in.Jf)
				}
			case bpfJGE:
				if a >= in.K {
					pc += int(in.Jt)
				} else {
					pc += int(in.Jf)
				}
			default:
				return 0
			}
		case bpfRET:
			return in.K
		default:
			return 0
		}
	}
	return 0
}

// frame = radiotap(rtLen bytes, version 0) + 802.11 part of dotLen
// bytes whose first FC byte is fc.
func mkFrame(rtLen, dotLen int, fc byte) []byte {
	b := make([]byte, rtLen+dotLen)
	binary.LittleEndian.PutUint16(b[2:4], uint16(rtLen))
	if dotLen > 0 {
		b[rtLen] = fc
	}
	return b
}

func TestFilter(t *testing.T) {
	all, _ := parseFilterFlags("all", 24)
	onlyNull, _ := parseFilterFlags("null", 0)
	noLen, _ := parseFilterFlags("all", 0)

	cases := []struct {
		name string
		cfg  FilterConfig
		pkt  []byte
		pass bool
	}{
		{"beacon", all, mkFrame(8, 60, 0x80), true},
		{"beacon wide radiotap", all, mkFrame(36, 60, 0x80), true},
		{"probe resp exactly 24", all, mkFrame(8, 24, 0x50), true},
		{"mgmt 23 bytes = runt", all, mkFrame(8, 23, 0x80), false},
		{"ack", noLen, mkFrame(8, 10, 0xD4), false},
		{"rts", noLen, mkFrame(8, 16, 0xB4), false},
		{"cts", noLen, mkFrame(36, 10, 0xC4), false},
		{"block ack 32", all, mkFrame(8, 32, 0x94), false},
		{"block ack req", noLen, mkFrame(8, 24, 0x84), false},
		{"null data", all, mkFrame(8, 24, 0x48), false},
		{"qos null", all, mkFrame(8, 26, 0xC8), false},
		{"qos data (EAPOL path)", all, mkFrame(8, 120, 0x88), true},
		{"plain data", all, mkFrame(8, 80, 0x08), true},
		{"ps-poll, minlen off, not in list", noLen, mkFrame(8, 16, 0xA4), true},
		{"ps-poll, minlen 24", all, mkFrame(8, 16, 0xA4), false},
		{"ack passes when only null dropped", onlyNull, mkFrame(8, 10, 0xD4), true},
		{"null dropped when only null", onlyNull, mkFrame(8, 24, 0x48), false},
		{"radiotap len > packet", all, func() []byte { f := mkFrame(8, 30, 0x80); binary.LittleEndian.PutUint16(f[2:4], 200); return f }(), false},
		{"radiotap version 1", all, func() []byte { f := mkFrame(8, 30, 0x80); f[0] = 1; return f }(), false},
		{"radiotap len 4 (bogus)", all, func() []byte { f := mkFrame(8, 30, 0x80); binary.LittleEndian.PutUint16(f[2:4], 4); return f }(), false},
		{"rt len 0x0124 (high byte used)", all, mkFrame(0x124, 60, 0x80), true},
	}
	for _, c := range cases {
		prog, err := buildFilterProgram(c.cfg)
		if err != nil {
			t.Fatalf("%s: build: %v", c.name, err)
		}
		got := runBPF(prog, c.pkt) != 0
		if got != c.pass {
			t.Errorf("%s: pass=%v, want %v", c.name, got, c.pass)
		}
	}
}

func TestParseFlags(t *testing.T) {
	if _, err := parseFilterFlags("ack,bogus", 24); err == nil {
		t.Error("expected error for unknown token")
	}
	cfg, _ := parseFilterFlags("none", 0)
	if !cfg.isNoop() {
		t.Error("none + minlen 0 should be a no-op")
	}
}
