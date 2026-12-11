// ring.go
//
// TPACKET_V3 + mmap ring buffer capture path, replacing one
// Recvfrom() syscall per packet with batches handed over a block at
// a time. This is, bar none, the least-verified file in this
// project so far — more so than the radiotap parser or the EAPOL
// path, both of which at least deal with on-the-wire formats that
// don't depend on exactly which kernel you're running. This does:
// the tpacket_req3/tpacket_block_desc/tpacket3_hdr layouts below are
// transcribed from Documentation/networking/packet_mmap.rst (and the
// corresponding linux/if_packet.h) from memory, in a sandboxed
// session with no kernel headers, no `go doc`, and no way to open a
// real AF_PACKET socket to test against. I have deliberately only
// hardcoded the offsets I'm confident can't be wrong — see the two
// "ONLY THESE OFFSETS" comments below — and left everything else
// (seq_num, timestamps, the hv1 union, seqlock details) unread,
// specifically to keep the unverifiable surface as small as
// possible, the same reasoning as the OUI table: don't encode
// certainty I don't have.
//
// WHAT TO DO BEFORE TRUSTING THIS ON REAL TRAFFIC: run with -ring=1
// (default) side by side with -ring=0 (the old per-packet Recvfrom
// path, still here and unchanged) against the same traffic, and
// diff packet counts and a few frame contents between the two
// pcapng files. If they don't match, the per-packet path is the
// known-good fallback — file an issue in your head, not in a crash.
//
// # LAYOUT NOTES
//
// tpacket_req3 (what we send via setsockopt(PACKET_RX_RING)): seven
// consecutive __u32 fields, no padding (all the same size, so no
// alignment gaps) — tp_block_size, tp_block_nr, tp_frame_size,
// tp_frame_nr, tp_retire_blk_tov, tp_sizeof_priv,
// tp_feature_req_word. 28 bytes total.
//
// Each block in the ring starts with a struct tpacket_block_desc:
// version(u32), offset_to_priv(u32), then a union whose only variant
// we use (tpacket_hdr_v1) starts at offset 8. (An earlier version of
// this file forgot offset_to_priv and read every field 4 bytes too
// early: block_status was never seen as TP_STATUS_USER, so the ring
// looked permanently empty.) ONLY THESE OFFSETS are read, all of them
// before the struct's first alignment-sensitive field (seq_num,
// an __aligned_u64, which needs 8-byte alignment and would introduce
// padding we don't want to have to get right — so we simply never
// read it or anything after it):
//
//	offset 0  (u32) version            — unused
//	offset 4  (u32) offset_to_priv     — unused
//	offset 8  (u32) block_status       — TP_STATUS_USER bit tells us the block is ours to read
//	offset 12 (u32) num_pkts           — how many packets are packed into this block
//	offset 16 (u32) offset_to_first_pkt — byte offset (from block start) of the first tpacket3_hdr
//
// Each packet within a block starts with a struct tpacket3_hdr. ONLY
// THESE OFFSETS are read, all of them before the struct's union
// (hv1) and padding, which we never touch:
//
//	offset 0  (u32) tp_next_offset — byte offset, from the *current*
//	                 packet's start, to the next packet's start in
//	                 this block (0 or meaningless on the last packet
//	                 — we rely on num_pkts to know when to stop, not
//	                 on this being 0)
//	offset 12 (u32) tp_snaplen     — captured length of this packet
//	offset 24 (u16) tp_mac         — byte offset, from the current
//	                 packet's start, to where the actual captured
//	                 bytes begin (i.e. past this header and whatever
//	                 the kernel put between it and the data)
package app

import (
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// SOL_PACKET / PACKET_VERSION / PACKET_RX_RING / TPACKET_V3:
	// stable Linux ABI constants from linux/if_packet.h and
	// linux/socket.h. Defined here as our own untyped constants
	// instead of referencing unix.SOL_PACKET etc. — I can't confirm
	// from this sandbox whether golang.org/x/sys/unix exposes all of
	// these under these exact names, and a missing/renamed constant
	// would be a build break rather than a runtime surprise, so
	// there's nothing to gain from depending on it here.
	solPacket     = 263
	packetVersion = 10
	packetRxRing  = 5
	tpacketV3     = 2

	tpStatusUser = 1 << 0 // TP_STATUS_USER

	// Byte offsets inside struct tpacket_block_desc (see header comment).
	bdBlockStatus    = 8
	bdNumPkts        = 12
	bdOffsetFirstPkt = 16

	// Ring sizing. ringBlockSize must be a multiple of the page size
	// (4096 here comfortably divides 128 KiB); ringFrameSize must
	// divide ringBlockSize evenly and be a multiple of 16
	// (TPACKET_ALIGNMENT) — 2048 satisfies both. These aren't tuned
	// for any particular traffic rate, just reasonable Pi-sized
	// defaults; see ringBlockTimeoutMs below for what happens when a
	// block doesn't fill up.
	ringBlockSize = 1 << 17 // 128 KiB
	ringBlockNr   = 64      // 64 * 128 KiB = 8 MiB ring
	ringFrameSize = 2048

	// tp_retire_blk_tov: milliseconds the kernel waits for a block to
	// fill before handing it to us anyway, even partially full. Without
	// this, a quiet channel could leave captured frames sitting in an
	// unretired block indefinitely.
	ringBlockTimeoutMs = 60
)

// ringReader owns the mmap'd ring and walks it one packet at a time.
// Not safe for concurrent use — same as PcapNGWriter, this project
// only ever drives one from a single capture loop.
type ringReader struct {
	fd         int
	mem        []byte
	blockSize  int
	blockCount int

	curBlock int
	curOff   int // byte offset of the next unread packet within blockBytes(curBlock)
	pktsLeft int // packets in the current block we haven't consumed yet
}

// setupRing switches fd (an already-bound AF_PACKET/SOCK_RAW socket,
// same as the one the legacy Recvfrom path uses) to TPACKET_V3 and
// maps its receive ring. fd must not have anything else reading from
// it afterwards — once PACKET_RX_RING is set, packets arrive in the
// mmap'd ring, not via ordinary Recvfrom.
func setupRing(fd int) (*ringReader, error) {
	var verBuf [4]byte
	binary.LittleEndian.PutUint32(verBuf[:], tpacketV3)
	if err := rawSetsockopt(fd, solPacket, packetVersion, verBuf[:]); err != nil {
		return nil, fmt.Errorf("setsockopt PACKET_VERSION=TPACKET_V3: %w", err)
	}

	req := make([]byte, 28)
	binary.LittleEndian.PutUint32(req[0:4], ringBlockSize)
	binary.LittleEndian.PutUint32(req[4:8], ringBlockNr)
	binary.LittleEndian.PutUint32(req[8:12], ringFrameSize)
	binary.LittleEndian.PutUint32(req[12:16], (ringBlockSize/ringFrameSize)*ringBlockNr)
	binary.LittleEndian.PutUint32(req[16:20], ringBlockTimeoutMs)
	binary.LittleEndian.PutUint32(req[20:24], 0) // tp_sizeof_priv
	binary.LittleEndian.PutUint32(req[24:28], 0) // tp_feature_req_word
	if err := rawSetsockopt(fd, solPacket, packetRxRing, req); err != nil {
		return nil, fmt.Errorf("setsockopt PACKET_RX_RING: %w", err)
	}

	total := ringBlockSize * ringBlockNr
	mem, err := unix.Mmap(fd, 0, total, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap ring (%d bytes): %w", total, err)
	}

	return &ringReader{fd: fd, mem: mem, blockSize: ringBlockSize, blockCount: ringBlockNr}, nil
}

// Close unmaps the ring. It does not close fd — the caller opened
// it and owns its lifetime.
func (r *ringReader) Close() error {
	return unix.Munmap(r.mem)
}

func (r *ringReader) blockBytes(i int) []byte {
	return r.mem[i*r.blockSize : (i+1)*r.blockSize]
}

// NextFrame blocks until a captured frame is available and returns
// it, starting at the radiotap header — the same shape handleFrame
// already expects from the legacy Recvfrom path. The returned slice
// is a fresh copy, safe to retain past the next NextFrame call (the
// ring's own backing memory is reused by the kernel as soon as a
// block is retired, which can happen before NextFrame returns).
func (r *ringReader) NextFrame() ([]byte, error) {
	for {
		if r.pktsLeft == 0 {
			if err := r.advanceToReadyBlock(); err != nil {
				return nil, err
			}
			if r.pktsLeft == 0 {
				continue // empty/timeout-retired block; already handed back, try the next one
			}
		}

		block := r.blockBytes(r.curBlock)
		frame, nextOffset, ok := readOnePacket(block, r.curOff)
		r.pktsLeft--
		if !ok || nextOffset == 0 || r.pktsLeft == 0 {
			r.retireCurrentBlock()
		} else {
			r.curOff += int(nextOffset)
		}

		if !ok {
			continue // malformed packet entry; move on rather than return garbage
		}
		out := make([]byte, len(frame))
		copy(out, frame)
		return out, nil
	}
}

// advanceToReadyBlock waits (via poll) for the current block to be
// marked TP_STATUS_USER, then reads its packet count and the offset
// of its first packet. A block the kernel retired empty (e.g. on the
// tp_retire_blk_tov timeout with nothing captured) is immediately
// handed back with pktsLeft left at 0, so the caller's loop just
// tries the next block.
func (r *ringReader) advanceToReadyBlock() error {
	block := r.blockBytes(r.curBlock)
	for loadBlockStatus(block)&tpStatusUser == 0 {
		if err := r.poll(); err != nil {
			return err
		}
	}

	numPkts := binary.LittleEndian.Uint32(block[bdNumPkts : bdNumPkts+4])
	offsetToFirst := binary.LittleEndian.Uint32(block[bdOffsetFirstPkt : bdOffsetFirstPkt+4])
	if numPkts == 0 {
		r.retireCurrentBlock()
		return nil
	}
	r.pktsLeft = int(numPkts)
	r.curOff = int(offsetToFirst)
	return nil
}

// retireCurrentBlock hands the current block back to the kernel
// (TP_STATUS_KERNEL, via an atomic store — see storeBlockStatus for
// why a plain byte write isn't good enough here, particularly on
// ARM) and advances to the next block in ring order.
func (r *ringReader) retireCurrentBlock() {
	block := r.blockBytes(r.curBlock)
	storeBlockStatus(block, 0) // TP_STATUS_KERNEL
	r.curBlock = (r.curBlock + 1) % r.blockCount
	r.curOff = 0
	r.pktsLeft = 0
}

func (r *ringReader) poll() error {
	pfd := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
	_, err := unix.Poll(pfd, -1)
	if err != nil && err != unix.EINTR {
		return fmt.Errorf("poll: %w", err)
	}
	return nil
}

// readOnePacket extracts one packet's captured bytes from block at
// byte offset off, per the tpacket3_hdr offsets documented in this
// file's header comment. ok is false if off (or the snaplen/mac
// offset it reads) doesn't fit inside block — a bounds failure here
// most likely means this file's understanding of the layout is
// wrong for the kernel it's running against, and the caller treats
// it as "skip this packet", not as a reason to crash.
func readOnePacket(block []byte, off int) (frame []byte, nextOffset uint32, ok bool) {
	const fixedHdrLen = 26 // through tp_net (offset 24, 2 bytes) — see header comment
	if off < 0 || off+fixedHdrLen > len(block) {
		return nil, 0, false
	}
	hdr := block[off:]
	nextOffset = binary.LittleEndian.Uint32(hdr[0:4])
	snaplen := binary.LittleEndian.Uint32(hdr[12:16])
	macOff := binary.LittleEndian.Uint16(hdr[24:26])

	start := off + int(macOff)
	end := start + int(snaplen)
	if start < off || end > len(block) || end < start {
		return nil, nextOffset, false
	}
	return block[start:end], nextOffset, true
}

// storeBlockStatus/loadBlockStatus access a block's block_status
// field (byte offset 4) as a genuine atomic word, not the four
// individual byte-stores binary.LittleEndian.PutUint32 would do.
// That distinction matters here specifically: this word is how we
// hand a block back to the kernel, which can start reusing it the
// moment it sees TP_STATUS_KERNEL, and ARM (unlike x86) does not
// give a plain store the ordering guarantees that would make a torn
// or reordered write merely "unlikely to matter" instead of a real
// bug. The byte-offset arithmetic is exactly storeBlockStatus's own
// comment's offset 8 — block[8:12] — reinterpreted as a *uint32 via
// unsafe.Pointer; alignment is guaranteed because mmap'd pages start
// page-aligned and 8 is itself 4-byte aligned.
func storeBlockStatus(block []byte, status uint32) {
	p := (*uint32)(unsafe.Pointer(&block[bdBlockStatus]))
	atomic.StoreUint32(p, status)
}

func loadBlockStatus(block []byte) uint32 {
	p := (*uint32)(unsafe.Pointer(&block[bdBlockStatus]))
	return atomic.LoadUint32(p)
}

// rawSetsockopt calls setsockopt(2) directly via Syscall6 rather
// than through any golang.org/x/sys/unix typed helper (SetsockoptInt
// and friends don't cover an arbitrary-struct option like
// tpacket_req3, and I can't confirm from this sandbox whether a
// byte-buffer-accepting variant exists under some name). SYS_SETSOCKOPT
// and Syscall6 are about as close to "guaranteed to exist with this
// signature" as this package gets, which is exactly why this uses
// them instead of guessing at a higher-level wrapper.
func rawSetsockopt(fd, level, name int, value []byte) error {
	if len(value) == 0 {
		return fmt.Errorf("rawSetsockopt: empty value")
	}
	_, _, errno := unix.Syscall6(unix.SYS_SETSOCKOPT,
		uintptr(fd), uintptr(level), uintptr(name),
		uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
