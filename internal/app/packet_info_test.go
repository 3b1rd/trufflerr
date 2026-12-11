package app

import (
	"encoding/binary"
	"net"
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
