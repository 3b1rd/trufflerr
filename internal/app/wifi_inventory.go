package app

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"trufflerr/internal/storage"
)

// wifi_inventory.go builds a passive survey of the access points visible to a
// monitor-mode adapter: SSID, BSSID, vendor, channel/band, advertised
// security, signal strength and how many distinct stations were seen talking
// to each AP. It only reads frames the radio already delivered; nothing is
// transmitted.
//
// Everything here is pure parsing plus a bounded in-memory table, so the same
// code serves the live LCD view and offline analysis of a PCAPNG file.

const (
	apInventoryLimit    = 256 // access points kept in memory
	apClientLimit       = 128 // stations tracked per access point
	ssidMaxBytes        = 32
	beaconFixedParams   = 12 // timestamp(8) + interval(2) + capability(2)
	capabilityPrivacy   = 1 << 4
	ieSSID              = 0
	ieDSParameterSet    = 3
	ieRSN               = 48
	ieHTOperation       = 61
	ieVendorSpecific    = 221
	rsnCapMFPRequired   = 1 << 6
	rsnCapMFPCapable    = 1 << 7
	secOpen             = "OPEN"
	secWEP              = "WEP"
	subtypeAssocRequest = 0x0
	subtypeReassocReq   = 0x2
)

// beaconInfo is what a beacon or probe response says about its network.
type beaconInfo struct {
	SSID     string
	Hidden   bool
	Channel  int // 0 when the frame carries no channel element
	Security string
	Cipher   string // advertised pairwise/group cipher suites, e.g. CCMP or TKIP
	PMF      string // "", "capable" or "required"
}

// parseBeaconIEs decodes the tagged parameters that follow the fixed beacon
// fields. Every length is validated; a malformed element ends parsing and the
// fields gathered so far are returned.
func parseBeaconIEs(capability uint16, ies []byte) beaconInfo {
	info := beaconInfo{SSID: "<no-ssid-tag>"}
	var rsn []byte
	var ciphers []string
	haveWPA1 := false
	for len(ies) >= 2 {
		id, n := ies[0], int(ies[1])
		if 2+n > len(ies) {
			break
		}
		body := ies[2 : 2+n]
		ies = ies[2+n:]
		switch id {
		case ieSSID:
			info.SSID, info.Hidden = cleanSSID(body)
		case ieDSParameterSet:
			if len(body) >= 1 && body[0] >= 1 && body[0] <= 14 && info.Channel == 0 {
				info.Channel = int(body[0])
			}
		case ieHTOperation:
			if len(body) >= 1 && body[0] > 0 && info.Channel == 0 {
				info.Channel = int(body[0])
			}
		case ieRSN:
			rsn = body
			ciphers = append(ciphers, parseRSNCipherSuites(body, [3]byte{0x00, 0x0f, 0xac})...)
		case ieVendorSpecific:
			// Microsoft WPA1 information element: OUI 00:50:F2, type 1.
			if len(body) >= 4 && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xf2 && body[3] == 0x01 {
				haveWPA1 = true
				ciphers = append(ciphers, parseRSNCipherSuites(body[4:], [3]byte{0x00, 0x50, 0xf2})...)
			}
		}
	}
	info.Security, info.PMF = classifySecurity(capability, rsn, haveWPA1)
	if len(ciphers) > 0 {
		unique := make(map[string]struct{}, len(ciphers))
		for _, cipher := range ciphers {
			unique[cipher] = struct{}{}
		}
		ordered := make([]string, 0, len(unique))
		for cipher := range unique {
			ordered = append(ordered, cipher)
		}
		sort.Strings(ordered)
		info.Cipher = strings.Join(ordered, "/")
	}
	return info
}

func parseRSNCipherSuites(body []byte, oui [3]byte) []string {
	if len(body) < 8 || binary.LittleEndian.Uint16(body[:2]) != 1 {
		return nil
	}
	var out []string
	appendSuite := func(suite []byte) {
		if len(suite) != 4 || suite[0] != oui[0] || suite[1] != oui[1] || suite[2] != oui[2] {
			return
		}
		name := ""
		switch suite[3] {
		case 1:
			name = "WEP40"
		case 2:
			name = "TKIP"
		case 4:
			name = "CCMP"
		case 5:
			name = "WEP104"
		case 8:
			name = "GCMP"
		case 9:
			name = "GCMP-256"
		case 10:
			name = "CCMP-256"
		}
		if name != "" {
			out = append(out, name)
		}
	}
	appendSuite(body[2:6]) // group cipher
	pairwiseCount := int(binary.LittleEndian.Uint16(body[6:8]))
	if pairwiseCount > (len(body)-8)/4 {
		return out
	}
	off := 8
	for i := 0; i < pairwiseCount; i++ {
		appendSuite(body[off : off+4])
		off += 4
	}
	return out
}

// cleanSSID makes an SSID safe for the LCD, logs and file names. Hidden
// networks advertise either a zero-length SSID or a run of NUL bytes.
func cleanSSID(raw []byte) (string, bool) {
	if len(raw) > ssidMaxBytes {
		raw = raw[:ssidMaxBytes]
	}
	allNul := true
	for _, b := range raw {
		if b != 0 {
			allNul = false
			break
		}
	}
	if len(raw) == 0 || allNul {
		return "<hidden>", true
	}
	var sb strings.Builder
	for _, r := range string(raw) {
		switch {
		case r == '\uFFFD' || r < 0x20 || r == 0x7f:
			sb.WriteByte('?')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String(), false
}

// classifySecurity names the advertised security from the capability field
// and the RSN / WPA information elements.
func classifySecurity(capability uint16, rsn []byte, wpa1 bool) (security, pmf string) {
	if len(rsn) == 0 {
		switch {
		case wpa1:
			return "WPA", ""
		case capability&capabilityPrivacy != 0:
			return secWEP, ""
		default:
			return secOpen, ""
		}
	}
	akm, caps, ok := parseRSN(rsn)
	if !ok {
		return "WPA2", ""
	}
	label := akmLabel(akm)
	if wpa1 {
		label = "WPA/" + label
	}
	switch {
	case caps&rsnCapMFPRequired != 0:
		pmf = "required"
	case caps&rsnCapMFPCapable != 0:
		pmf = "capable"
	}
	return label, pmf
}

// rsnAKM is a bit set of the authentication and key-management suites an RSN
// element advertises (IEEE 802.11-2020 table 9-190, OUI 00-0F-AC only).
type rsnAKM uint32

const (
	akmEAP rsnAKM = 1 << iota
	akmPSK
	akmSAE
	akmOWE
	akmSuiteB192
	akmOther
)

// parseRSN extracts the AKM suite set and RSN capabilities from an RSN
// element body. It returns ok=false when the element is truncated.
func parseRSN(b []byte) (akm rsnAKM, caps uint16, ok bool) {
	if len(b) < 2+4+2 || binary.LittleEndian.Uint16(b[0:2]) != 1 {
		return 0, 0, false
	}
	off := 2 + 4 // version + group cipher
	pairwise := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	if pairwise > (len(b)-off)/4 {
		return 0, 0, false
	}
	off += pairwise * 4
	if off+2 > len(b) {
		return 0, 0, false
	}
	count := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	if count > (len(b)-off)/4 {
		return 0, 0, false
	}
	for i := 0; i < count; i++ {
		suite := b[off : off+4]
		off += 4
		if suite[0] != 0x00 || suite[1] != 0x0f || suite[2] != 0xac {
			akm |= akmOther
			continue
		}
		switch suite[3] {
		case 1, 3, 5, 11, 13, 14, 15, 16, 17: // 802.1X, FT, SHA-256/384, Suite-B, FILS
			akm |= akmEAP
		case 12:
			akm |= akmSuiteB192
		case 2, 4, 6, 19, 20: // PSK variants
			akm |= akmPSK
		case 8, 9, 24, 25: // SAE variants
			akm |= akmSAE
		case 18: // OWE
			akm |= akmOWE
		default:
			akm |= akmOther
		}
	}
	if off+2 <= len(b) {
		caps = binary.LittleEndian.Uint16(b[off : off+2])
	}
	return akm, caps, true
}

func akmLabel(akm rsnAKM) string {
	switch {
	case akm&akmSuiteB192 != 0:
		return "WPA3-EAP-192"
	case akm&akmSAE != 0 && akm&akmPSK != 0:
		return "WPA2/WPA3"
	case akm&akmSAE != 0:
		return "WPA3-SAE"
	case akm&akmOWE != 0:
		return "OWE"
	case akm&akmEAP != 0:
		return "WPA2-EAP"
	case akm&akmPSK != 0:
		return "WPA2-PSK"
	default:
		return "WPA2"
	}
}

// ---------------------------------------------------------------- channels

// channelFromFrequency maps a center frequency in MHz to a channel number.
// Unknown frequencies yield 0.
func channelFromFrequency(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz <= 2472:
		return (mhz - 2407) / 5
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115:
		return (mhz - 5950) / 5
	}
	return 0
}

// bandForFrequency names the band of a center frequency.
func bandForFrequency(mhz int) string {
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4G"
	case mhz >= 5150 && mhz < 5925:
		return "5G"
	case mhz >= 5925 && mhz <= 7125:
		return "6G"
	}
	return ""
}

// extractRadiotapFrequency returns the channel center frequency in MHz from a
// radiotap header (field bit 3). The hopper's idea of the current channel can
// lag the radio, so this is the authoritative source when present.
func extractRadiotapFrequency(rt []byte) (int, bool) {
	if len(rt) < 8 {
		return 0, false
	}
	first := binary.LittleEndian.Uint32(rt[4:8])
	pos := 8
	for present := first; present&(1<<31) != 0; {
		if pos+4 > len(rt) {
			return 0, false
		}
		present = binary.LittleEndian.Uint32(rt[pos : pos+4])
		pos += 4
	}
	if first&(1<<3) == 0 {
		return 0, false
	}
	for _, f := range fieldsBeforeAntennaSignal {
		if f.bit > 3 {
			break
		}
		if first&(1<<uint(f.bit)) == 0 {
			continue
		}
		if f.align > 1 && pos%f.align != 0 {
			pos += f.align - pos%f.align
		}
		if f.bit == 3 {
			if pos+2 > len(rt) {
				return 0, false
			}
			return int(binary.LittleEndian.Uint16(rt[pos : pos+2])), true
		}
		pos += f.size
	}
	return 0, false
}

// --------------------------------------------------------------- inventory

// APRecord is one access point in the inventory.
type APRecord struct {
	BSSID     string    `json:"bssid"`
	SSID      string    `json:"ssid"`
	Hidden    bool      `json:"hidden"`
	Vendor    string    `json:"vendor,omitempty"`
	Channel   int       `json:"channel"`
	Band      string    `json:"band,omitempty"`
	Security  string    `json:"security"`
	Cipher    string    `json:"cipher,omitempty"`
	PMF       string    `json:"pmf,omitempty"`
	RSSI      int       `json:"rssi_dbm"`
	BestRSSI  int       `json:"best_rssi_dbm"`
	Beacons   uint64    `json:"beacons"`
	Clients   int       `json:"clients"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type apEntry struct {
	APRecord
	clients map[[6]byte]struct{}
}

// apInventory is a bounded, concurrency-safe access point table.
type apInventory struct {
	mu      sync.RWMutex
	aps     map[[6]byte]*apEntry
	evicted uint64
	lookup  func([6]byte) (string, bool)
}

func newAPInventory() *apInventory {
	return &apInventory{aps: make(map[[6]byte]*apEntry), lookup: storage.LookupVendor}
}

// Reset clears the table.
func (inv *apInventory) Reset() {
	inv.mu.Lock()
	inv.aps = make(map[[6]byte]*apEntry)
	inv.evicted = 0
	inv.mu.Unlock()
}

// Len returns the number of access points currently tracked.
func (inv *apInventory) Len() int {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return len(inv.aps)
}

// ObserveBeacon records a beacon or probe response. d is the 802.11 frame
// (radiotap already stripped); freqMHz is the radiotap channel frequency or 0
// and hintChannel is the hopper's channel, used only as a last resort.
func (inv *apInventory) ObserveBeacon(d []byte, rssi int8, freqMHz, hintChannel int, at time.Time) {
	if len(d) < 24+beaconFixedParams {
		return
	}
	fc := binary.LittleEndian.Uint16(d[0:2])
	if (fc>>2)&0x3 != frameTypeMgmt {
		return
	}
	if sub := (fc >> 4) & 0xf; sub != subtypeBeacon && sub != subtypeProbeResp {
		return
	}
	var bssid [6]byte
	copy(bssid[:], d[16:22])
	capability := binary.LittleEndian.Uint16(d[24+10 : 24+12])
	info := parseBeaconIEs(capability, d[24+beaconFixedParams:])
	channel := info.Channel
	if freqMHz > 0 {
		if c := channelFromFrequency(freqMHz); c > 0 {
			channel = c
		}
	}
	if channel == 0 {
		channel = hintChannel
	}

	inv.mu.Lock()
	defer inv.mu.Unlock()
	ap, ok := inv.aps[bssid]
	if !ok {
		if len(inv.aps) >= apInventoryLimit {
			inv.evictStalestLocked()
		}
		vendor := ""
		if inv.lookup != nil {
			vendor, _ = inv.lookup(bssid)
		}
		ap = &apEntry{
			APRecord: APRecord{
				BSSID: formatMACBytes(bssid[:]), Vendor: vendor, FirstSeen: at,
			},
			clients: make(map[[6]byte]struct{}),
		}
		inv.aps[bssid] = ap
	}
	ap.Beacons++
	ap.LastSeen = at
	// A probe response for a hidden network reveals its name; never let a
	// later empty-SSID beacon erase a name we already learned.
	if !(info.Hidden && ap.SSID != "" && !ap.Hidden) {
		ap.SSID, ap.Hidden = info.SSID, info.Hidden
	}
	ap.Security, ap.Cipher, ap.PMF = info.Security, info.Cipher, info.PMF
	if channel > 0 {
		ap.Channel = channel
	}
	if band := bandForFrequency(freqMHz); band != "" {
		ap.Band = band
	} else if ap.Band == "" && channel > 0 && channel <= 14 {
		ap.Band = "2.4G"
	}
	if rssi != 0 {
		ap.RSSI = int(rssi)
		if ap.BestRSSI == 0 || int(rssi) > ap.BestRSSI {
			ap.BestRSSI = int(rssi)
		}
	}
}

// ObserveStation attributes a station to the AP it was seen exchanging data
// frames with. d is the 802.11 data frame. Group-addressed frames and 4-address
// (WDS) frames carry no single station and are ignored.
func (inv *apInventory) ObserveStation(d []byte) {
	if len(d) < 24 {
		return
	}
	fc := binary.LittleEndian.Uint16(d[0:2])
	if (fc>>2)&0x3 != frameTypeData {
		return
	}
	bssid, station, ok := dataFrameAddrs(d, fc&0x0100 != 0, fc&0x0200 != 0)
	if !ok || station[0]&0x01 != 0 {
		return
	}
	inv.noteStation(bssid, station)
}

// ObserveAssociation attributes the sender of an (re)association request to
// the AP it is joining.
func (inv *apInventory) ObserveAssociation(d []byte) {
	if len(d) < 24 {
		return
	}
	fc := binary.LittleEndian.Uint16(d[0:2])
	sub := (fc >> 4) & 0xf
	if (fc>>2)&0x3 != frameTypeMgmt || (sub != subtypeAssocRequest && sub != subtypeReassocReq) {
		return
	}
	var bssid, station [6]byte
	copy(bssid[:], d[4:10])
	copy(station[:], d[10:16])
	if station[0]&0x01 != 0 {
		return
	}
	inv.noteStation(bssid, station)
}

func (inv *apInventory) noteStation(bssid, station [6]byte) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	ap, ok := inv.aps[bssid]
	if !ok {
		return // only count stations of APs we have identified
	}
	if _, seen := ap.clients[station]; seen || len(ap.clients) >= apClientLimit {
		return
	}
	ap.clients[station] = struct{}{}
	ap.Clients = len(ap.clients)
}

func (inv *apInventory) evictStalestLocked() {
	var victim [6]byte
	var oldest time.Time
	first := true
	for k, ap := range inv.aps {
		if first || ap.LastSeen.Before(oldest) {
			victim, oldest, first = k, ap.LastSeen, false
		}
	}
	if !first {
		delete(inv.aps, victim)
		inv.evicted++
	}
}

// APSort selects the order of a snapshot.
type APSort int

const (
	APSortSignal  APSort = iota // strongest current signal first
	APSortName                  // SSID, then BSSID
	APSortClients               // most stations first
)

func (s APSort) String() string {
	switch s {
	case APSortName:
		return "NAME"
	case APSortClients:
		return "CLIENTS"
	default:
		return "SIGNAL"
	}
}

// Snapshot returns a sorted copy of the inventory.
func (inv *apInventory) Snapshot(order APSort) []APRecord {
	inv.mu.RLock()
	out := make([]APRecord, 0, len(inv.aps))
	for _, ap := range inv.aps {
		out = append(out, ap.APRecord)
	}
	inv.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch order {
		case APSortName:
			if a.SSID != b.SSID {
				return strings.ToLower(a.SSID) < strings.ToLower(b.SSID)
			}
		case APSortClients:
			if a.Clients != b.Clients {
				return a.Clients > b.Clients
			}
		default:
			if a.RSSI != b.RSSI {
				if a.RSSI == 0 || b.RSSI == 0 { // unknown signal sorts last
					return b.RSSI == 0
				}
				return a.RSSI > b.RSSI
			}
		}
		return a.BSSID < b.BSSID
	})
	return out
}

// Evicted reports how many access points were dropped to honour the bound.
func (inv *apInventory) Evicted() uint64 {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return inv.evicted
}

// liveAPs is the process-wide inventory behind the Wi-Fi views.
var liveAPs = newAPInventory()

// securityCounts tallies a snapshot by security label for summaries.
func securityCounts(aps []APRecord) []NamedStat {
	counts := make(map[string]uint64)
	for _, ap := range aps {
		counts[ap.Security]++
	}
	out := make([]NamedStat, 0, len(counts))
	for name, n := range counts {
		out = append(out, NamedStat{Name: name, Packets: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// channelOccupancy returns the number of access points per channel, busiest
// first. It answers "which channel is least crowded?" at a glance.
func channelOccupancy(aps []APRecord) []ChannelStat {
	counts := make(map[int]uint64)
	for _, ap := range aps {
		if ap.Channel > 0 {
			counts[ap.Channel]++
		}
	}
	out := make([]ChannelStat, 0, len(counts))
	for ch, n := range counts {
		out = append(out, ChannelStat{Channel: ch, Packets: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		return out[i].Channel < out[j].Channel
	})
	return out
}

func (r APRecord) String() string {
	return fmt.Sprintf("%s %s ch%d %s %ddBm", r.SSID, r.BSSID, r.Channel, r.Security, r.RSSI)
}
