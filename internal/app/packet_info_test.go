package app

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testIPv4DataFrame(ipProtocol byte, srcPort, dstPort uint16) []byte {
	frame := make([]byte, 8+24+8+20+20)
	// Minimal radiotap header: version 0, no optional fields, length 8.
	binary.LittleEndian.PutUint16(frame[2:4], 8)
	d := frame[8:]
	binary.LittleEndian.PutUint16(d[:2], 0x0008) // 802.11 data frame
	copy(d[4:10], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(d[10:16], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(d[16:22], []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60})
	llc := d[24:32]
	copy(llc[:6], []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00})
	binary.BigEndian.PutUint16(llc[6:8], 0x0800) // IPv4
	ip := d[32:]
	ip[0] = 0x45
	ip[9] = ipProtocol
	copy(ip[12:16], net.ParseIP("192.0.2.10").To4())
	copy(ip[16:20], net.ParseIP("198.51.100.20").To4())
	transport := ip[20:]
	binary.BigEndian.PutUint16(transport[0:2], srcPort)
	binary.BigEndian.PutUint16(transport[2:4], dstPort)
	transport[12] = 0x50 // 20-byte TCP header; harmless for UDP test too
	return frame
}

func TestDecodePacketInfoHTTPAndDNS(t *testing.T) {
	httpFrame := testIPv4DataFrame(6, 43122, 80)
	http := decodePacketInfo(httpFrame, 8, -42, true, 6)
	if http.Protocol != "HTTP" {
		t.Fatalf("protocol = %q, want HTTP", http.Protocol)
	}
	if http.SourceIP != "192.0.2.10" || http.DestIP != "198.51.100.20" {
		t.Fatalf("IPs = %q -> %q", http.SourceIP, http.DestIP)
	}
	if !http.HasPorts || http.SourcePort != 43122 || http.DestPort != 80 {
		t.Fatalf("ports = %d -> %d (has=%v)", http.SourcePort, http.DestPort, http.HasPorts)
	}
	if http.RSSI != -42 || !http.HasRSSI || http.Channel != 6 {
		t.Fatalf("radio details lost: %+v", http)
	}
	if http.HexPreview == "" || len(http.ASCIIPreview) == 0 {
		t.Fatalf("frame preview missing: %+v", http)
	}

	dnsFrame := testIPv4DataFrame(17, 53000, 53)
	dns := decodePacketInfo(dnsFrame, 8, 0, false, 1)
	if dns.Protocol != "DNS" {
		t.Fatalf("protocol = %q, want DNS", dns.Protocol)
	}
}

func TestPacketLedgerProtocolFilterCounts(t *testing.T) {
	resetPacketLedger()
	livePacketLedger.add(PacketInfo{Protocol: "HTTP"})
	livePacketLedger.add(PacketInfo{Protocol: "DNS"})
	livePacketLedger.add(PacketInfo{Protocol: "ICMP"})
	if got := packetCount("ALL"); got != 3 {
		t.Fatalf("ALL count = %d, want 3", got)
	}
	if got := packetCount("TCP"); got != 1 {
		t.Fatalf("TCP count = %d, want 1", got)
	}
	if got := packetCount("UDP"); got != 1 {
		t.Fatalf("UDP count = %d, want 1", got)
	}
	if got := packetCount("DNS"); got != 1 {
		t.Fatalf("DNS count = %d, want 1", got)
	}
	if got := packetCount("HTTP"); got != 1 {
		t.Fatalf("HTTP count = %d, want 1", got)
	}
	if got := packetCount("ICMP"); got != 1 {
		t.Fatalf("ICMP count = %d, want 1", got)
	}
}

func TestSummarizeCaptureReadsPcapngPackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.pcapng")
	writer, err := NewPcapNGWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	frame := testIPv4DataFrame(6, 40000, 80)
	if err := writer.WritePacket(testNow(), frame); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	summary, err := summarizeCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Packets != 1 || !summary.HasLast || summary.Latest.Protocol != "HTTP" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func testNow() time.Time { return time.Now() }

func testEthernetIPv4Frame(ipProtocol byte, srcPort, dstPort uint16, vlanID uint16) []byte {
	vlanBytes := 0
	if vlanID > 0 {
		vlanBytes = 4
	}
	frame := make([]byte, 14+vlanBytes+20+20)
	copy(frame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	offset := 14
	if vlanID > 0 {
		binary.BigEndian.PutUint16(frame[12:14], 0x8100)
		binary.BigEndian.PutUint16(frame[14:16], vlanID&0x0fff)
		binary.BigEndian.PutUint16(frame[16:18], 0x0800)
		offset = 18
	} else {
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	}
	ip := frame[offset:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[9] = ipProtocol
	copy(ip[12:16], net.ParseIP("192.0.2.10").To4())
	copy(ip[16:20], net.ParseIP("198.51.100.20").To4())
	transport := ip[20:]
	binary.BigEndian.PutUint16(transport[0:2], srcPort)
	binary.BigEndian.PutUint16(transport[2:4], dstPort)
	transport[12] = 0x50
	return frame
}

func TestDecodeEthernetTCPUDPAndVLAN(t *testing.T) {
	tcpFrame := testEthernetIPv4Frame(6, 43122, 80, 0)
	tcp := decodeEthernetPacketInfo(tcpFrame)
	if tcp.Protocol != "HTTP" {
		t.Fatalf("Ethernet TCP protocol = %q, want HTTP", tcp.Protocol)
	}
	if tcp.SourceMAC != "aa:bb:cc:dd:ee:ff" || tcp.DestMAC != "00:11:22:33:44:55" {
		t.Fatalf("Ethernet MACs = %s -> %s", tcp.SourceMAC, tcp.DestMAC)
	}
	if tcp.SourceIP != "192.0.2.10" || tcp.DestIP != "198.51.100.20" {
		t.Fatalf("Ethernet IPs = %s -> %s", tcp.SourceIP, tcp.DestIP)
	}

	vlanFrame := testEthernetIPv4Frame(17, 53000, 5353, 100)
	vlan := decodeEthernetPacketInfo(vlanFrame)
	if vlan.Protocol != "DNS" || !vlan.HasPorts || vlan.SourcePort != 53000 || vlan.DestPort != 5353 {
		t.Fatalf("VLAN UDP/DNS decode = %+v", vlan)
	}
	if !vlan.HasVLAN || vlan.VLANID != 100 || vlan.Frame != "ETH VLAN" {
		t.Fatalf("VLAN metadata = %+v", vlan)
	}
}

func TestDecodeEthernetARPAndShortFrames(t *testing.T) {
	frame := make([]byte, 14+28)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)
	arp := frame[14:]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	copy(arp[14:18], net.ParseIP("192.0.2.1").To4())
	copy(arp[24:28], net.ParseIP("192.0.2.2").To4())
	got := decodeEthernetPacketInfo(frame)
	if got.Protocol != "ARP" || got.SourceIP != "192.0.2.1" || got.DestIP != "192.0.2.2" {
		t.Fatalf("ARP decode = %+v", got)
	}
	short := decodeEthernetPacketInfo([]byte{1, 2, 3})
	if short.Frame != "ETH SHORT" || short.Protocol != "OTHER" {
		t.Fatalf("short frame decode = %+v", short)
	}
}

func TestEthernetPCAPNGUsesEthernetLinkTypeAndSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ethernet.pcapng")
	writer, err := NewPcapNGWriterWithLinkType(path, linkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	frame := testEthernetIPv4Frame(17, 53000, 53, 0)
	if err := writer.WritePacket(testNow(), frame); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	summary, err := summarizeCapture(path)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Packets != 1 || !summary.HasLast || summary.Latest.Protocol != "DNS" {
		t.Fatalf("Ethernet capture summary = %+v", summary)
	}
}

func TestEthernetOverviewTracksUniqueMACAddresses(t *testing.T) {
	resetNetworkOverview()
	frame := testEthernetIPv4Frame(6, 50000, 443, 0)
	observeCapturedEthernetFrame(frame)
	count, latest, ok := ethernetOverviewSnapshot()
	if !ok || count != 2 || latest.Protocol != "TLS" {
		t.Fatalf("Ethernet overview = count %d latest %+v ok=%v", count, latest, ok)
	}
	resetNetworkOverview()
	if count, _, ok := ethernetOverviewSnapshot(); count != 0 || ok {
		t.Fatalf("Ethernet overview should reset; count=%d ok=%v", count, ok)
	}
}

func TestEthernetLayer2ProtocolFilters(t *testing.T) {
	resetPacketLedger()
	for _, protocol := range []string{"ARP", "EAPOL", "LLDP", "DHCP", "NTP"} {
		if !validProtocolFilter(protocol) || !protocolMatches(protocol, protocol) {
			t.Errorf("protocol filter %q should be available and match itself", protocol)
		}
		livePacketLedger.add(PacketInfo{Protocol: protocol})
		if got := packetCount(protocol); got != 1 {
			t.Errorf("%s count = %d, want 1", protocol, got)
		}
		if _, ok := latestPacket(protocol); !ok {
			t.Errorf("latest packet for %s not retained", protocol)
		}
	}
	if got := packetCount("ALL"); got != 5 {
		t.Fatalf("ALL count = %d, want 5", got)
	}
}

func TestDecodeEthernetEAPOLAndLLDP(t *testing.T) {
	for _, tc := range []struct {
		etherType uint16
		want      string
	}{
		{0x888e, "EAPOL"},
		{0x88cc, "LLDP"},
	} {
		frame := make([]byte, 18)
		copy(frame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
		copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
		binary.BigEndian.PutUint16(frame[12:14], tc.etherType)
		got := decodeEthernetPacketInfo(frame)
		if got.Protocol != tc.want {
			t.Errorf("EtherType %#04x decoded as %q, want %q", tc.etherType, got.Protocol, tc.want)
		}
	}
}

func TestControllerStartsEthernetCaptureWithEthernetLinkType(t *testing.T) {
	if captureFileOpen() {
		t.Fatal("test requires a closed capture file")
	}
	oldRunning := captureRunning.Load()
	oldOutput := initialCaptureOutput
	captureRunning.Store(false)
	path := filepath.Join(t.TempDir(), "controller-ethernet.pcapng")
	initialCaptureOutput = path
	t.Cleanup(func() {
		captureRunning.Store(false)
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		captureRunning.Store(oldRunning)
		initialCaptureOutput = oldOutput
	})

	ctl := newController("eth0", nil, 0, FilterConfig{})
	ctl.SetInterfaceKind(interfaceKindEthernet)
	if _, err := ctl.StartNewFile(); err != nil {
		t.Fatalf("start Ethernet capture: %v", err)
	}
	if !ctl.Running() || !ctl.CaptureFileOpen() {
		t.Fatal("Ethernet capture should be running with a file open")
	}
	if _, _, err := ctl.SaveAndStop(); err != nil {
		t.Fatalf("save Ethernet capture: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Ethernet PCAPNG file missing: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The IDB link-type is the first 16-bit field after the 28-byte SHB.
	if len(contents) < 38 || binary.LittleEndian.Uint16(contents[36:38]) != linkTypeEthernet {
		t.Fatalf("PCAPNG IDB link type = %d, want Ethernet (%d)", binary.LittleEndian.Uint16(contents[36:38]), linkTypeEthernet)
	}
}

func TestDecodeEthernetIPv6ExtensionHeader(t *testing.T) {
	frame := make([]byte, 14+40+8+8)
	copy(frame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := frame[14:]
	ip[0] = 0x60
	ip[6] = 0 // Hop-by-Hop extension header
	copy(ip[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip[24:40], net.ParseIP("2001:db8::2").To16())
	ext := ip[40:48]
	ext[0] = 17 // UDP next header
	ext[1] = 0  // 8-byte extension header
	udp := ip[48:]
	binary.BigEndian.PutUint16(udp[0:2], 53000)
	binary.BigEndian.PutUint16(udp[2:4], 53)

	got := decodeEthernetPacketInfo(frame)
	if got.Protocol != "DNS" || got.SourceIP != "2001:db8::1" || got.DestIP != "2001:db8::2" {
		t.Fatalf("IPv6 extension decode = %+v", got)
	}
	if !got.HasPorts || got.SourcePort != 53000 || got.DestPort != 53 {
		t.Fatalf("IPv6 UDP ports = %+v", got)
	}
}
