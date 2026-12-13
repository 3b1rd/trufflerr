package app

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PacketInfo is a best-effort decode of a captured Wi-Fi or Ethernet frame.
// Raw frames are always written to PCAPNG independently of this parser;
// encrypted or unsupported payloads are never altered or discarded.
type PacketInfo struct {
	At                time.Time
	Length            int
	RSSI              int8
	HasRSSI           bool
	Channel           int
	VLANID            uint16
	HasVLAN           bool
	Frame             string
	Protocol          string
	SourceMAC         string
	DestMAC           string
	SourceIP          string
	DestIP            string
	SourcePort        uint16
	DestPort          uint16
	HasPorts          bool
	TransportProtocol string
	TCPFlags          uint8
	DNSID             uint16
	DNSDomain         string
	DNSQueryType      string
	DNSIsResponse     bool
	DNSResponseCode   string
	DNSAnswers        []string
	DHCPMessage       string
	DHCPClientMAC     string
	DHCPClientIP      string
	DHCPRequestedIP   string
	DHCPServerIP      string
	DHCPHostname      string
	DHCPLeaseSeconds  uint32
	ICMPv6Type        string
	ICMPv6Code        byte
	IPv6Target        string
	IPv6LinkMAC       string
	DHCPv6Message     string
	DHCPv6ClientDUID  string
	DHCPv6ServerDUID  string
	DHCPv6ClientMAC   string
	DHCPv6Hostname    string
	DHCPv6Address     string
	DHCPv6Transaction string
	ARPOperation      string
	ARPSenderIP       string
	ARPTargetIP       string
	ARPSenderMAC      string
	ARPTargetMAC      string
	HexPreview        string
	ASCIIPreview      string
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

var protocolFilters = []string{"ALL", "TCP", "UDP", "DNS", "HTTP", "ICMP", "ICMPv6", "ARP", "EAPOL", "LLDP", "DHCP", "DHCPv6", "NTP"}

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
		return protocol == "UDP" || protocol == "DNS" || protocol == "DHCP" || protocol == "DHCPv6" || protocol == "NTP"
	case "DNS":
		return protocol == "DNS"
	case "HTTP":
		return protocol == "HTTP"
	case "ICMP":
		return protocol == "ICMP"
	case "ICMPv6":
		return protocol == "ICMPv6"
	case "ARP":
		return protocol == "ARP"
	case "EAPOL":
		return protocol == "EAPOL"
	case "LLDP":
		return protocol == "LLDP"
	case "DHCP":
		return protocol == "DHCP"
	case "DHCPv6":
		return protocol == "DHCPv6"
	case "NTP":
		return protocol == "NTP"
	default:
		return false
	}
}

func packetMatchesFilter(filter string, p PacketInfo) bool {
	if filter == "TCP" && p.TransportProtocol != "" {
		return p.TransportProtocol == "TCP"
	}
	if filter == "UDP" && p.TransportProtocol != "" {
		return p.TransportProtocol == "UDP"
	}
	return protocolMatches(filter, p.Protocol)
}

func (l *packetLedger) add(p PacketInfo) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts["ALL"]++
	l.latest["ALL"] = p
	for _, filter := range protocolFilters[1:] {
		if packetMatchesFilter(filter, p) {
			l.counts[filter]++
			l.latest[filter] = p
		}
	}
	l.history = append(l.history, p)
	if len(l.history) > 32 {
		copy(l.history, l.history[len(l.history)-32:])
		l.history = l.history[:32]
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
		if packetMatchesFilter(filter, p) {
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
func observeCapturedFrame(frame []byte, radiotapLen int, rssi int8, hasRSSI bool, channel int) PacketInfo {
	info := decodePacketInfo(frame, radiotapLen, rssi, hasRSSI, channel)
	livePacketLedger.add(info)
	liveSession.add(info)
	return info
}

func observeCapturedEthernetFrame(frame []byte) PacketInfo {
	info := decodeEthernetPacketInfo(frame)
	livePacketLedger.add(info)
	liveSession.add(info)
	observeEthernetOverview(info)
	return info
}

// decodeEthernetPacketInfo parses Ethernet II with optional stacked VLAN
// headers, then reuses the IPv4/IPv6 and transport decoders shared with Wi-Fi.
func decodeEthernetPacketInfo(frame []byte) PacketInfo {
	p := PacketInfo{
		At: time.Now(), Length: len(frame), Frame: "ETHERNET", Protocol: "OTHER",
	}
	previewLen := len(frame)
	if previewLen > 8 {
		previewLen = 8
	}
	if previewLen > 0 {
		p.HexPreview = hex.EncodeToString(frame[:previewLen])
		var ascii strings.Builder
		for _, b := range frame[:previewLen] {
			if b >= 0x20 && b <= 0x7e {
				ascii.WriteByte(b)
			} else {
				ascii.WriteByte('.')
			}
		}
		p.ASCIIPreview = ascii.String()
	}
	if len(frame) < 14 {
		p.Frame = "ETH SHORT"
		return p
	}
	p.DestMAC = formatMACBytes(frame[0:6])
	p.SourceMAC = formatMACBytes(frame[6:12])
	etherType := binary.BigEndian.Uint16(frame[12:14])
	offset := 14
	for depth := 0; depth < 4 && isVLANTag(etherType); depth++ {
		if len(frame) < offset+4 {
			p.Protocol = "VLAN"
			p.Frame = "ETH VLAN"
			return p
		}
		tci := binary.BigEndian.Uint16(frame[offset : offset+2])
		p.VLANID = tci & 0x0fff
		p.HasVLAN = true
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	if p.HasVLAN {
		p.Frame = "ETH VLAN"
	}
	payload := frame[offset:]
	switch etherType {
	case 0x0800: // IPv4
		decodeIPv4(&p, payload)
	case 0x86dd: // IPv6
		decodeIPv6(&p, payload)
	case 0x0806: // ARP
		decodeARP(&p, payload)
	case 0x888e:
		p.Protocol = "EAPOL"
	case 0x88cc:
		p.Protocol = "LLDP"
	case 0x8863, 0x8864:
		p.Protocol = "PPPoE"
	case 0x8847, 0x8848:
		p.Protocol = "MPLS"
	default:
		p.Protocol = "ETHERNET"
	}
	return p
}

func isVLANTag(etherType uint16) bool {
	switch etherType {
	case 0x8100, 0x88a8, 0x9100:
		return true
	default:
		return false
	}
}

func decodeARP(p *PacketInfo, arp []byte) {
	p.Protocol = "ARP"
	if len(arp) < 28 || binary.BigEndian.Uint16(arp[0:2]) != 1 ||
		binary.BigEndian.Uint16(arp[2:4]) != 0x0800 || arp[4] != 6 || arp[5] != 4 {
		return
	}
	p.ARPSenderMAC = formatMACBytes(arp[8:14])
	p.ARPSenderIP = net.IP(arp[14:18]).String()
	p.ARPTargetMAC = formatMACBytes(arp[18:24])
	p.ARPTargetIP = net.IP(arp[24:28]).String()
	p.SourceMAC = p.ARPSenderMAC
	p.DestMAC = p.ARPTargetMAC
	p.SourceIP = p.ARPSenderIP
	p.DestIP = p.ARPTargetIP
	switch binary.BigEndian.Uint16(arp[6:8]) {
	case 1:
		p.ARPOperation = "REQUEST"
	case 2:
		p.ARPOperation = "REPLY"
	default:
		p.ARPOperation = "OTHER"
	}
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
		decodeARP(p, payload)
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
	nextHeader := ip[6]
	payload := ip[40:]
	// Walk the common IPv6 extension headers with strict bounds checks.
	// Limit the chain length so malformed packets cannot monopolize the UI loop.
	for depth := 0; depth < 8; depth++ {
		switch nextHeader {
		case 0, 43, 60, 135, 139, 140: // hop-by-hop, routing, destination, mobility, HIP, Shim6
			if len(payload) < 2 {
				return
			}
			headerLen := (int(payload[1]) + 1) * 8
			if headerLen > len(payload) {
				return
			}
			nextHeader = payload[0]
			payload = payload[headerLen:]
		case 44: // fragment
			if len(payload) < 8 {
				return
			}
			fragmentOffset := binary.BigEndian.Uint16(payload[2:4]) & 0xfff8
			nextHeader = payload[0]
			payload = payload[8:]
			if fragmentOffset != 0 {
				return // non-initial fragments do not contain the transport header
			}
		case 51: // authentication header
			if len(payload) < 2 {
				return
			}
			headerLen := (int(payload[1]) + 2) * 4
			if headerLen > len(payload) {
				return
			}
			nextHeader = payload[0]
			payload = payload[headerLen:]
		case 50: // ESP payload is encrypted
			p.Protocol = "ENCRYPTED"
			return
		default:
			decodeTransport(p, nextHeader, payload)
			return
		}
	}
}

func decodeTransport(p *PacketInfo, nextHeader byte, payload []byte) {
	switch nextHeader {
	case 6: // TCP
		p.Protocol = "TCP"
		p.TransportProtocol = "TCP"
		if len(payload) < 20 {
			return
		}
		p.SourcePort = binary.BigEndian.Uint16(payload[0:2])
		p.DestPort = binary.BigEndian.Uint16(payload[2:4])
		p.HasPorts = true
		p.TCPFlags = payload[13]
		headerLen := int(payload[12]>>4) * 4
		if headerLen < 20 || headerLen > len(payload) {
			return
		}
		application := payload[headerLen:]
		switch {
		case p.SourcePort == 80 || p.SourcePort == 8080 || p.DestPort == 80 || p.DestPort == 8080:
			p.Protocol = "HTTP"
		case p.SourcePort == 443 || p.DestPort == 443:
			p.Protocol = "TLS"
		case p.SourcePort == 53 || p.DestPort == 53:
			p.Protocol = "DNS"
			if len(application) >= 2 {
				length := int(binary.BigEndian.Uint16(application[:2]))
				if length > 0 && length <= len(application)-2 {
					decodeDNS(p, application[2:2+length])
				}
			}
		}
	case 17: // UDP
		p.Protocol = "UDP"
		p.TransportProtocol = "UDP"
		if len(payload) < 8 {
			return
		}
		p.SourcePort = binary.BigEndian.Uint16(payload[0:2])
		p.DestPort = binary.BigEndian.Uint16(payload[2:4])
		p.HasPorts = true
		udpLength := int(binary.BigEndian.Uint16(payload[4:6]))
		application := payload[8:]
		if udpLength >= 8 && udpLength-8 < len(application) {
			application = application[:udpLength-8]
		}
		switch {
		case isDNSPort(p.SourcePort) || isDNSPort(p.DestPort):
			p.Protocol = "DNS"
			decodeDNS(p, application)
		case isDHCPPort(p.SourcePort) || isDHCPPort(p.DestPort):
			p.Protocol = "DHCP"
			decodeDHCP(p, application)
		case isDHCPv6Port(p.SourcePort) || isDHCPv6Port(p.DestPort):
			p.Protocol = "DHCPv6"
			decodeDHCPv6(p, application)
		case p.SourcePort == 123 || p.DestPort == 123:
			p.Protocol = "NTP"
		}
	case 1:
		p.Protocol = "ICMP"
	case 58:
		decodeICMPv6(p, payload)
	}
}

func decodeICMPv6(p *PacketInfo, icmp []byte) {
	p.Protocol = "ICMPv6"
	if len(icmp) < 4 {
		return
	}
	p.ICMPv6Code = icmp[1]
	typeNames := map[byte]string{
		128: "ECHO REQUEST", 129: "ECHO REPLY", 130: "MLD QUERY",
		131: "MLD REPORT", 132: "MLD DONE", 133: "ROUTER SOLICITATION",
		134: "ROUTER ADVERTISEMENT", 135: "NEIGHBOR SOLICITATION",
		136: "NEIGHBOR ADVERTISEMENT", 137: "REDIRECT",
	}
	p.ICMPv6Type = typeNames[icmp[0]]
	if p.ICMPv6Type == "" {
		p.ICMPv6Type = fmt.Sprintf("TYPE %d", icmp[0])
	}

	optionOffset := 0
	switch icmp[0] {
	case 133:
		if len(icmp) < 8 {
			return
		}
		optionOffset = 8
	case 134:
		if len(icmp) < 16 {
			return
		}
		optionOffset = 16
	case 135, 136:
		if len(icmp) < 24 {
			return
		}
		p.IPv6Target = net.IP(icmp[8:24]).String()
		optionOffset = 24
	case 137:
		if len(icmp) < 40 {
			return
		}
		p.IPv6Target = net.IP(icmp[8:24]).String()
		optionOffset = 40
	default:
		return
	}
	p.IPv6LinkMAC = decodeNeighborLinkLayerOption(icmp[optionOffset:])
}

func decodeNeighborLinkLayerOption(options []byte) string {
	for offset := 0; offset+2 <= len(options); {
		optionType := options[offset]
		optionLength := int(options[offset+1]) * 8
		if optionLength == 0 || optionLength > len(options)-offset {
			return ""
		}
		if (optionType == 1 || optionType == 2) && optionLength >= 8 {
			return formatMACBytes(options[offset+2 : offset+8])
		}
		offset += optionLength
	}
	return ""
}

func duidLinkLayerMAC(duid []byte) string {
	if len(duid) < 10 {
		return ""
	}
	typeID := binary.BigEndian.Uint16(duid[:2])
	hardwareTypeOffset := 2
	linkAddressOffset := 4
	switch typeID {
	case 1:
		if len(duid) < 14 {
			return ""
		}
		linkAddressOffset = 8
	case 3:
		linkAddressOffset = 4
	default:
		return ""
	}
	if binary.BigEndian.Uint16(duid[hardwareTypeOffset:hardwareTypeOffset+2]) != 1 || len(duid) < linkAddressOffset+6 {
		return ""
	}
	return formatMACBytes(duid[linkAddressOffset : linkAddressOffset+6])
}

func isDHCPv6Port(port uint16) bool {
	return port == 546 || port == 547
}

func decodeDHCPv6(p *PacketInfo, message []byte) {
	if len(message) < 4 {
		return
	}
	typeNames := map[byte]string{
		1: "SOLICIT", 2: "ADVERTISE", 3: "REQUEST", 4: "CONFIRM",
		5: "RENEW", 6: "REBIND", 7: "REPLY", 8: "RELEASE",
		9: "DECLINE", 11: "INFORMATION-REQUEST", 12: "RELAY-FORW",
		13: "RELAY-REPL",
	}
	p.DHCPv6Message = typeNames[message[0]]
	if p.DHCPv6Message == "" {
		p.DHCPv6Message = fmt.Sprintf("TYPE %d", message[0])
	}
	p.DHCPv6Transaction = fmt.Sprintf("%06x", uint32(message[1])<<16|uint32(message[2])<<8|uint32(message[3]))
	decodeDHCPv6Options(p, message[4:], 0)
}

func decodeDHCPv6Options(p *PacketInfo, options []byte, depth int) {
	if depth > 4 {
		return
	}
	for offset := 0; offset+4 <= len(options); {
		code := binary.BigEndian.Uint16(options[offset : offset+2])
		length := int(binary.BigEndian.Uint16(options[offset+2 : offset+4]))
		offset += 4
		if length > len(options)-offset {
			return
		}
		option := options[offset : offset+length]
		switch code {
		case 1:
			p.DHCPv6ClientDUID = hex.EncodeToString(option)
			p.DHCPv6ClientMAC = duidLinkLayerMAC(option)
		case 2:
			p.DHCPv6ServerDUID = hex.EncodeToString(option)
		case 3, 25:
			if length >= 12 {
				decodeDHCPv6Options(p, option[12:], depth+1)
			}
		case 4:
			if length >= 4 {
				decodeDHCPv6Options(p, option[4:], depth+1)
			}
		case 5:
			if length >= 24 && p.DHCPv6Address == "" {
				p.DHCPv6Address = net.IP(option[:16]).String()
			}
		case 39:
			if length >= 2 {
				if name, _, ok := readDNSName(option, 1); ok {
					p.DHCPv6Hostname = name
				}
			}
		}
		offset += length
	}
}

func isDNSPort(port uint16) bool {
	return port == 53 || port == 5353 || port == 5355
}

func isDHCPPort(port uint16) bool {
	return port == 67 || port == 68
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
	liveEthernetOverview.mu.Lock()
	liveEthernetOverview.devices = make(map[string]bool)
	liveEthernetOverview.latest = PacketInfo{}
	liveEthernetOverview.haveLatest = false
	liveEthernetOverview.mu.Unlock()
	resetNetworkIntelligence()
}

var liveEthernetOverview = struct {
	mu         sync.RWMutex
	devices    map[string]bool
	latest     PacketInfo
	haveLatest bool
}{devices: make(map[string]bool)}

func observeEthernetOverview(info PacketInfo) {
	liveEthernetOverview.mu.Lock()
	if isUnicastMAC(info.SourceMAC) {
		liveEthernetOverview.devices[info.SourceMAC] = true
	}
	if isUnicastMAC(info.DestMAC) {
		liveEthernetOverview.devices[info.DestMAC] = true
	}
	liveEthernetOverview.latest = info
	liveEthernetOverview.haveLatest = true
	liveEthernetOverview.mu.Unlock()
}

func ethernetOverviewSnapshot() (int, PacketInfo, bool) {
	liveEthernetOverview.mu.RLock()
	defer liveEthernetOverview.mu.RUnlock()
	return len(liveEthernetOverview.devices), liveEthernetOverview.latest, liveEthernetOverview.haveLatest
}

func isUnicastMAC(value string) bool {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 || mac[0]&0x01 != 0 {
		return false
	}
	var allZero byte
	for _, octet := range mac {
		allZero |= octet
	}
	return allZero != 0
}
