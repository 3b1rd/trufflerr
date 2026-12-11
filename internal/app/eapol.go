// eapol.go
//
// Passive EAPOL / 4-way-handshake observation path for trufflerr.
//
// Scope and intent, to be explicit about what this is and isn't:
//
//   - This is a *parser*, not an attacker. It never transmits
//     anything (no deauth, no disassoc, no forged frames of any
//     kind) — trufflerr only has a raw AF_PACKET socket opened with
//     unix.SOCK_RAW for *receiving*, nothing ever calls Sendto. The
//     only way a handshake ends up in the capture is a client (or
//     roaming AP) reauthenticating on its own, which is exactly the
//     "passive, no deauth" design goal from the project notes.
//   - handleFrame() in monitor_capture.go already writes every
//     received radiotap+802.11 frame to the pcapng file regardless
//     of type, so the EAPOL frames themselves are already being
//     recorded losslessly before this file ever sees them. What this
//     file adds is purely in-memory bookkeeping: recognizing EAPOL
//     key frames inside 802.11 data frames, classifying which of the
//     four 4-way-handshake messages each one is, and printing a
//     one-line notice (eventually: the LCD status line) when a
//     BSSID/station pair has accumulated a crackable pair of
//     messages (M1+M2 at minimum). Turning that into a hashcat
//     22000-format export is a separate, later step — this is just
//     detection + the metadata (ANonce/SNonce/BSSID/STA/SSID-so-far)
//     that the planned SQLite index will want.
//
// 802.11 DATA FRAME HEADER
//
// Unlike the fixed 24-byte management header monitor_capture.go
// already parses, a data frame header's length is conditional on two
// bits in Frame Control:
//
//   - ToDS and FromDS (bits 8–9 of FC) select the address field
//     layout. When BOTH are set (the WDS/4-address case, used by
//     some mesh/repeater traffic) there is a fourth 6-byte address
//     field between the sequence control and the body. Ordinary
//     station<->AP traffic only ever sets one of the two bits, so
//     Addr4 is the exception, not the rule, but we still have to
//     check for it or every following offset is wrong.
//   - The subtype nibble's bit 3 (i.e. subtype & 0x08) marks a QoS
//     data frame, which inserts a 2-byte QoS Control field right
//     after the (3- or 4-address) header.
//   - Separately, FC's Order bit (bit 15, the high bit of the first
//     FC byte) means an HT Control field (4 bytes) follows the QoS
//     Control field. This is a 2017-era 802.11n/ac addition; AR9271
//     captures in monitor mode will mostly be non-HT management
//     traffic, but client data frames on modern phones can set it.
//
// Getting any one of these wrong shifts every subsequent byte, which
// is the same class of bug the radiotap parser's header comment
// describes for TSFT/Channel alignment — so the offsets below are
// computed field-by-field and verified against len(d) at each step
// rather than assumed as one fixed struct.
//
// LLC/SNAP + EAPOL
//
// Data frame bodies are logical-link-control encapsulated: an 8-byte
// LLC/SNAP header (AA AA 03 00 00 00 <ethertype:2>) precedes the
// actual payload. EAPOL is ethertype 0x888E. We only care about that
// one ethertype here; everything else (ordinary IP traffic, ARP,
// etc.) is discarded immediately after the SNAP header check.
//
// # EAPOL-KEY (4-WAY HANDSHAKE) FRAME
//
// After the 4-byte EAPOL header (version, type=0x03 EAPOL-Key,
// body length) comes the EAPOL-Key body:
//
//	offset  size  field
//	0       1     Descriptor Type (0x02 = RSN/WPA2, 0xFE = WPA1)
//	1       2     Key Information (big-endian; bitfield, see below)
//	3       2     Key Length
//	5       8     Key Replay Counter
//	13      32    Key Nonce  (ANonce in M1/M3, SNonce in M2/M4)
//	45      16    Key IV
//	61      8     Key RSC
//	69      8     Key ID (reserved)
//	77      16    Key MIC
//	93      2     Key Data Length
//	95      ...   Key Data
//
// Key Information bit layout (bit 0 = LSB of the 16-bit big-endian
// value), per IEEE 802.11-2020 §9.4.1.1 / the original 802.11i text:
//
//	bits 0-2  Key Descriptor Version
//	bit  3    Key Type        (1 = Pairwise)
//	bits 4-5  reserved (WEP Key Index pre-RSN; unused here)
//	bit  6    Install
//	bit  7    Key Ack
//	bit  8    Key MIC
//	bit  9    Secure
//	bit  10   Error
//	bit  11   Request
//	bit  12   Encrypted Key Data
//	bit  13   SMK Message
//	bits 14-15 reserved
//
// The four messages of the pairwise handshake are distinguished by
// exactly the combination classifyMessage() checks below; this is
// the same logic Wireshark's EAPOL dissector and every handshake
// tool (hashcat's hcxdumptool included) use.
package app

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"
	"trufflerr/internal/storage"
)

const (
	fcOrderBit = 1 << 15 // bit 15 of Frame Control (first two bytes, LE on the wire)

	llcSNAPLen     = 8
	etherTypeEAPOL = 0x888E

	eapolHdrLen     = 4
	eapolTypeKey    = 0x03
	eapolKeyBodyLen = 95 // through Key Data Length; Key Data (variable) follows
)

// handshakeMsg is what we keep from a single captured EAPOL-Key
// frame. We keep the nonce and MIC/replay counter mainly because
// they're exactly the fields the SQLite index (and, eventually, a
// 22000 exporter) will want; we are not attempting any cracking or
// derivation ourselves.
type handshakeMsg struct {
	msgNum int // 1-4, or 0 if the Key Info bits didn't match a known pattern
	seenAt time.Time
	replay uint64
	nonce  [32]byte
	hasMIC bool
	mic    [16]byte
}

// handshakeState accumulates the messages seen for one (BSSID,
// station) pair. A "pair" here means AP BSSID and the client MAC on
// the other end of the 4-way handshake, which for ToDS/FromDS data
// frames is recoverable from Addr1/Addr2 (see dataFrameAddrs).
type handshakeState struct {
	bssid    [6]byte
	station  [6]byte
	msgs     map[int]handshakeMsg // keyed by msgNum (1-4); msgNum 0 entries are dropped
	ssid     string               // filled in opportunistically if we've seen a beacon for this BSSID
	notified bool                 // true once we've already printed the "crackable pair" line for this state
}

var (
	handshakeMu    sync.Mutex
	handshakeStore = map[[12]byte]*handshakeState{} // key: bssid(6) ++ station(6)
)

// parseDataFrame is handleFrame's entry point for 802.11 data frames
// (frameType == 2). It is intentionally narrow: anything that isn't
// recognizably an EAPOL-Key frame is dropped as soon as we can tell,
// with no attempt to decode encrypted payloads (EAPOL itself is
// always sent in the clear, even on an otherwise-encrypted link,
// since it's what negotiates the encryption).
func parseDataFrame(d []byte, rssi int8) {
	if len(d) < 24 {
		return
	}
	fc := binary.LittleEndian.Uint16(d[0:2])
	toDS := fc&0x0100 != 0
	fromDS := fc&0x0200 != 0
	subtype := (fc >> 4) & 0xF
	isQoS := subtype&0x08 != 0
	order := fc&fcOrderBit != 0

	bssid, station, ok := dataFrameAddrs(d, toDS, fromDS)
	if !ok {
		return
	}

	off := 24
	if toDS && fromDS {
		off += 6 // Addr4
	}
	if isQoS {
		off += 2 // QoS Control
	}
	if order {
		off += 4 // HT Control
	}
	if off+llcSNAPLen > len(d) {
		return
	}

	llc := d[off : off+llcSNAPLen]
	// AA AA 03 | 00 00 00 | ethertype(2)
	if llc[0] != 0xAA || llc[1] != 0xAA || llc[2] != 0x03 {
		return
	}
	if llc[3] != 0x00 || llc[4] != 0x00 || llc[5] != 0x00 {
		return // non-standard SNAP OUI; not plain EAPOL, skip
	}
	ethertype := binary.BigEndian.Uint16(llc[6:8])
	if ethertype != etherTypeEAPOL {
		return
	}

	body := d[off+llcSNAPLen:]
	if len(body) < eapolHdrLen+eapolKeyBodyLen {
		return
	}
	eapolType := body[1]
	if eapolType != eapolTypeKey {
		return // EAPOL-Start/Logoff/MKA/etc — not a handshake message
	}
	key := body[eapolHdrLen:]

	keyInfo := binary.BigEndian.Uint16(key[1:3])
	msgNum := classifyMessage(keyInfo)
	if msgNum == 0 {
		return
	}

	msg := handshakeMsg{
		msgNum: msgNum,
		seenAt: time.Now(),
		replay: binary.BigEndian.Uint64(key[5:13]),
	}
	copy(msg.nonce[:], key[13:45])
	if keyInfo&(1<<8) != 0 { // Key MIC bit
		copy(msg.mic[:], key[77:93])
		msg.hasMIC = true
	}

	recordHandshakeMsg(bssid, station, msg, rssi)
}

// classifyMessage maps the Key Information bits to a 4-way-handshake
// message number 1-4, or 0 if it doesn't match any of the four
// (e.g. it's a group-key handshake message instead — out of scope
// for now, same as the project notes' "still missing" list implies).
func classifyMessage(keyInfo uint16) int {
	ack := keyInfo&(1<<7) != 0
	mic := keyInfo&(1<<8) != 0
	secure := keyInfo&(1<<9) != 0
	install := keyInfo&(1<<6) != 0

	switch {
	case ack && !mic && !secure:
		return 1
	case !ack && mic && !secure:
		return 2
	case ack && mic && secure && install:
		return 3
	case !ack && mic && secure && !install:
		return 4
	default:
		return 0
	}
}

// dataFrameAddrs picks the AP BSSID and station MAC out of Addr1-3
// according to the ToDS/FromDS combination. The 4-address (ToDS &&
// FromDS) WDS case is reported as not-ok here: both addresses on
// that path are APs/portals, not a single station, so it doesn't fit
// the (bssid, station) model the rest of this file assumes, and
// handshake traffic practically never appears on that path anyway.
func dataFrameAddrs(d []byte, toDS, fromDS bool) (bssid, station [6]byte, ok bool) {
	switch {
	case !toDS && !fromDS:
		// IBSS/ad-hoc: Addr1=DA, Addr2=SA, Addr3=BSSID. Not the
		// infrastructure case this project targets, but harmless to
		// handle: treat Addr3 as bssid and Addr2 as the station.
		copy(bssid[:], d[16:22])
		copy(station[:], d[10:16])
		return bssid, station, true
	case toDS && !fromDS:
		// station -> AP: Addr1=BSSID, Addr2=SA(station), Addr3=DA
		copy(bssid[:], d[4:10])
		copy(station[:], d[10:16])
		return bssid, station, true
	case !toDS && fromDS:
		// AP -> station: Addr1=DA(station), Addr2=BSSID, Addr3=SA
		copy(station[:], d[4:10])
		copy(bssid[:], d[10:16])
		return bssid, station, true
	default:
		return bssid, station, false // 4-address WDS frame, see comment above
	}
}

// recordHandshakeMsg stores msg under (bssid, station), and prints a
// one-line notice the first time a given pair has both an M1 and an
// M2 — the minimum pair hashcat needs for an offline attempt against
// the PSK. We don't require M3/M4 to notify, since on a busy channel
// hop schedule we may well roam off-channel before the AP's retry of
// M3 lands; the index is keyed so a later M3/M4 for the same pair
// still gets merged in if we come back.
func recordHandshakeMsg(bssid, station [6]byte, msg handshakeMsg, rssi int8) {
	var key [12]byte
	copy(key[0:6], bssid[:])
	copy(key[6:12], station[:])

	handshakeMu.Lock()
	defer handshakeMu.Unlock()

	st, exists := handshakeStore[key]
	if !exists {
		st = &handshakeState{bssid: bssid, station: station, msgs: map[int]handshakeMsg{}}
		handshakeStore[key] = st
	}
	st.msgs[msg.msgNum] = msg

	globalIndexDB.RecordHandshakeSighting(bssid, station, 1<<uint(msg.msgNum-1), capturePath)

	_, haveM1 := st.msgs[1]
	_, haveM2 := st.msgs[2]
	_, haveM3 := st.msgs[3]
	_, haveM4 := st.msgs[4]

	if !st.notified && haveM1 && haveM2 {
		st.notified = true
		full := ""
		if haveM3 && haveM4 {
			full = " (all 4 messages)"
		} else if haveM3 {
			full = " (+M3)"
		}

		vendor, haveVendor := storage.LookupVendor(bssid)
		if haveVendor {
			vendorIndex.NoteVendorSighting(vendor)
		} else {
			vendor = "-"
		}

		fmt.Printf("HANDSHAKE BSSID=%02x:%02x:%02x:%02x:%02x:%02x vendor=%-24q STA=%02x:%02x:%02x:%02x:%02x:%02x RSSI=%d%s\n",
			bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], vendor,
			station[0], station[1], station[2], station[3], station[4], station[5],
			rssi, full)
	}
}
