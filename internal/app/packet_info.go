package app

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PacketInfo is a best-effort decode of a captured 802.11 frame. Raw frames
// are always written to PCAPNG independently of this parser; encrypted or
// unsupported payloads are simply reported as DATA/ENCRYPTED.
type PacketInfo struct {
	At           time.Time
	Length       int
	RSSI         int8
	HasRSSI      bool
	Channel      int
	Frame        string
	Protocol     string
	SourceMAC    string
	DestMAC      string
	SourceIP     string
	DestIP       string
	SourcePort   uint16
	DestPort     uint16
	HasPorts     bool
	HexPreview   string
	ASCIIPreview string
}

type packetLedger struct {
	mu      sync.RWMutex
	counts  map[string]uint64
	latest  map[string]PacketInfo
	history []PacketInfo
}

var livePacketLedger = packetLedger{
	counts: make(map[string]uint64),
	latest: make(map[string]PacketInfo),
}

var protocolFilters = []string{"ALL", "TCP", "UDP", "DNS", "HTTP", "ICMP"}

func validProtocolFilter(s string) bool {
	for _, v := range protocolFilters {
		if s == v {
			return true
		}
	}
	return false
}

func protocolMatches(filter, protocol string) bool {
	switch filter {
	case "ALL":
		return true
	case "TCP":
		return protocol == "TCP" || protocol == "HTTP" || protocol == "TLS"
	case "UDP":
		return protocol == "UDP" || protocol == "DNS"
	case "DNS":
		return protocol == "DNS"
	case "HTTP":
		return protocol == "HTTP"
	case "ICMP":
		return protocol == "ICMP" || protocol == "ICMPv6"
	default:
		return false
	}
}

func (l *packetLedger) add(p PacketInfo) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts["ALL"]++
	if protocolMatches("TCP", p.Protocol) {
		l.counts["TCP"]++
	}
	if protocolMatches("UDP", p.Protocol) {
		l.counts["UDP"]++
	}
	for _, filter := range []string{"DNS", "HTTP", "ICMP"} {
		if protocolMatches(filter, p.Protocol) {
			l.counts[filter]++
		}
	}
	l.latest["ALL"] = p
	l.history = append(l.history, p)
	if len(l.history) > 32 {
		copy(l.history, l.history[len(l.history)-32:])
		l.history = l.history[:32]
	}
	for _, filter := range protocolFilters[1:] {
		if protocolMatches(filter, p.Protocol) {
			l.latest[filter] = p
		}
	}
}

func packetCount(filter string) uint64 {
	livePacketLedger.mu.RLock()
	defer livePacketLedger.mu.RUnlock()
	return livePacketLedger.counts[filter]
}

func latestPacket(filter string) (PacketInfo, bool) {
	livePacketLedger.mu.RLock()
	defer livePacketLedger.mu.RUnlock()
	p, ok := livePacketLedger.latest[filter]
	return p, ok
}

func recentPackets(filter string, limit int) []PacketInfo {
	livePacketLedger.mu.RLock()
	defer livePacketLedger.mu.RUnlock()
	if limit <= 0 {
		return nil
	}
	packets := make([]PacketInfo, 0, limit)
	for i := len(livePacketLedger.history) - 1; i >= 0 && len(packets) < limit; i-- {
		p := livePacketLedger.history[i]
		if protocolMatches(filter, p.Protocol) {
			packets = append(packets, p)
		}
	}
	return packets
}

func resetPacketLedger() {
	livePacketLedger.mu.Lock()
	livePacketLedger.counts = make(map[string]uint64)
	livePacketLedger.latest = make(map[string]PacketInfo)
	livePacketLedger.history = nil
	livePacketLedger.mu.Unlock()
}

// observeCapturedFrame is called after the raw frame has been written to the
// active PCAPNG file. Its result is for the LCD only and never filters capture.
func observeCapturedFrame(frame []byte, radiotapLen int, rssi int8, hasRSSI bool, channel int) {
	livePacketLedger.add(decodePacketInfo(frame, radiotapLen, rssi, hasRSSI, channel))
}

func decodePacketInfo(frame []byte, radiotapLen int, rssi int8, hasRSSI bool, channel int) PacketInfo {
	p := PacketInfo{
		At: time.Now(), Length: len(frame), RSSI: rssi, HasRSSI: hasRSSI,
		Channel: channel, Frame: "UNKNOWN", Protocol: "OTHER",
	}
	if radiotapLen < 0 || radiotapLen > len(frame) || len(frame)-radiotapLen < 2 {
		return p
	}
	d := frame[radiotapLen:]
	previewLen := len(d)
	if previewLen > 8 {
		previewLen = 8
	}
	if previewLen > 0 {
		p.HexPreview = hex.EncodeToString(d[:previewLen])
		var ascii strings.Builder
		for _, b := range d[:previewLen] {
			if b >= 0x20 && b <= 0x7e {
				ascii.WriteByte(b)
			} else {
				ascii.WriteByte('.')
			}
		}
		p.ASCIIPreview = ascii.String()
	}
	fc := binary.LittleEndian.Uint16(d[:2])
	frameType := (fc >> 2) & 0x3
	subtype := (fc >> 4) & 0xf

	switch frameType {
	case frameTypeMgmt:
		p.Frame = "MGMT " + managementSubtype(subtype)
		if len(d) >= 24 {
			p.DestMAC = formatMACBytes(d[4:10])
			p.SourceMAC = formatMACBytes(d[10:16])
		}
		p.Protocol = "MGMT"
	case 1:
		p.Frame, p.Protocol = "CONTROL", "CONTROL"
		if len(d) >= 10 {
			p.DestMAC = formatMACBytes(d[4:10])
		}
	case frameTypeData:
		p.Frame = "DATA"
		decodeDataFrame(&p, d, fc, subtype)
	default:
		p.Frame, p.Protocol = "EXT", "OTHER"
	}
	return p
}

func managementSubtype(subtype uint16) string {
	names := [...]string{"ASSOC", "AS-RESP", "REASSOC", "REAS-RESP", "PROBE", "PROBE-RESP", "TIMING", "BEACON", "ATIM", "DISASSOC", "AUTH", "DEAUTH", "ACTION", "ACTION-NOACK", "RES14", "RES15"}
	if int(subtype) >= len(names) {
		return "MGMT"
	}
	return names[subtype]
}

func formatMACBytes(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return strings.ToLower(net.HardwareAddr(b[:6]).String())
}

func decodeDataFrame(p *PacketInfo, d []byte, fc uint16, subtype uint16) {
	if len(d) < 24 {
		p.Protocol = "DATA"
		return
	}
	toDS, fromDS := fc&(1<<8) != 0, fc&(1<<9) != 0
	addr1, addr2, addr3 := d[4:10], d[10:16], d[16:22]
	headerLen := 24
	var addr4 []byte
	if toDS && fromDS {
		if len(d) < 30 {
			p.Protocol = "DATA"
			return
		}
		addr4 = d[24:30]
		headerLen += 6
	}
	switch {
	case !toDS && !fromDS:
		p.DestMAC, p.SourceMAC = formatMACBytes(addr1), formatMACBytes(addr2)
	case toDS && !fromDS:
		p.DestMAC, p.SourceMAC = formatMACBytes(addr3), formatMACBytes(addr2)
	case !toDS && fromDS:
		p.DestMAC, p.SourceMAC = formatMACBytes(addr1), formatMACBytes(addr3)
	default:
		p.DestMAC, p.SourceMAC = formatMACBytes(addr3), formatMACBytes(addr4)
	}

	// QoS control follows addr4 (when present) and precedes any HT control.
	if subtype&0x8 != 0 {
		headerLen += 2
		if fc&(1<<15) != 0 {
			headerLen += 4
		}
	}
	if len(d) < headerLen {
		p.Protocol = "DATA"
		return
	}
	if fc&(1<<14) != 0 {
		p.Protocol = "ENCRYPTED"
		p.Frame = "DATA/ENC"
		return
	}
	if len(d) < headerLen+8 {
		p.Protocol = "DATA"
		return
	}
	llc := d[headerLen:]
	if llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03 {
		p.Protocol = "DATA"
		return
	}
	etherType := binary.BigEndian.Uint16(llc[6:8])
	payload := llc[8:]
	switch etherType {
	case 0x0800:
		decodeIPv4(p, payload)
	case 0x86dd:
		decodeIPv6(p, payload)
	case 0x0806:
		p.Protocol = "ARP"
	case 0x888e:
		p.Protocol = "EAPOL"
	default:
		p.Protocol = "DATA"
	}
}

func decodeIPv4(p *PacketInfo, ip []byte) {
	p.Protocol = "IPv4"
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return
	}
	hlen := int(ip[0]&0x0f) * 4
	if hlen < 20 || len(ip) < hlen {
		return
	}
	p.SourceIP = net.IP(ip[12:16]).String()
	p.DestIP = net.IP(ip[16:20]).String()
	if binary.BigEndian.Uint16(ip[6:8])&0x1fff != 0 {
		return // non-initial fragment: transport header is not present
	}
	decodeTransport(p, ip[9], ip[hlen:])
}

func decodeIPv6(p *PacketInfo, ip []byte) {
	p.Protocol = "IPv6"
	if len(ip) < 40 || ip[0]>>4 != 6 {
		return
	}
	p.SourceIP = net.IP(ip[8:24]).String()
	p.DestIP = net.IP(ip[24:40]).String()
	// Extension headers are intentionally not walked yet. A common direct
	// TCP/UDP/ICMPv6 next-header can be decoded without guessing offsets.
	decodeTransport(p, ip[6], ip[40:])
}

func decodeTransport(p *PacketInfo, nextHeader byte, payload []byte) {
	switch nextHeader {
	case 6: // TCP
		p.Protocol = "TCP"
		if len(payload) < 20 {
			return
		}
		p.SourcePort = binary.BigEndian.Uint16(payload[0:2])
		p.DestPort = binary.BigEndian.Uint16(payload[2:4])
		p.HasPorts = true
		if p.SourcePort == 80 || p.SourcePort == 8080 || p.DestPort == 80 || p.DestPort == 8080 {
			p.Protocol = "HTTP"
		} else if p.SourcePort == 443 || p.DestPort == 443 {
			p.Protocol = "TLS"
		}
	case 17: // UDP
		p.Protocol = "UDP"
		if len(payload) < 8 {
			return
		}
		p.SourcePort = binary.BigEndian.Uint16(payload[0:2])
		p.DestPort = binary.BigEndian.Uint16(payload[2:4])
		p.HasPorts = true
		if p.SourcePort == 53 || p.DestPort == 53 || p.SourcePort == 5353 || p.DestPort == 5353 {
			p.Protocol = "DNS"
		}
	case 1:
		p.Protocol = "ICMP"
	case 58:
		p.Protocol = "ICMPv6"
	}
}

func packetPorts(p PacketInfo) string {
	if !p.HasPorts {
		return "-"
	}
	return strconv.Itoa(int(p.SourcePort)) + " > " + strconv.Itoa(int(p.DestPort))
}

func packetEndpoint(ip, mac string) string {
	if ip != "" {
		return ip
	}
	if mac != "" {
		return mac
	}
	return "-"
}

// networkOverview holds a small live summary of beacon/probe-response
// observations. It is intentionally separate from the lossless PCAP writer.
type networkObservation struct {
	BSSID   string
	SSID    string
	Vendor  string
	Channel int32
	RSSI    int8
}

var liveNetworks = struct {
	mu        sync.RWMutex
	seen      map[string]bool
	strongest networkObservation
	haveBest  bool
}{seen: make(map[string]bool)}

func observeNetwork(bssid [6]byte, ssid, vendor string, channel int32, rssi int8) {
	key := formatMACBytes(bssid[:])
	liveNetworks.mu.Lock()
	liveNetworks.seen[key] = true
	if rssi != 0 && (!liveNetworks.haveBest || rssi > liveNetworks.strongest.RSSI) {
		liveNetworks.strongest = networkObservation{
			BSSID: key, SSID: ssid, Vendor: vendor, Channel: channel, RSSI: rssi,
		}
		liveNetworks.haveBest = true
	}
	liveNetworks.mu.Unlock()
}

func networkOverviewSnapshot() (int, networkObservation, bool) {
	liveNetworks.mu.RLock()
	defer liveNetworks.mu.RUnlock()
	return len(liveNetworks.seen), liveNetworks.strongest, liveNetworks.haveBest
}

func resetNetworkOverview() {
	liveNetworks.mu.Lock()
	liveNetworks.seen = make(map[string]bool)
	liveNetworks.strongest = networkObservation{}
	liveNetworks.haveBest = false
	liveNetworks.mu.Unlock()
}
