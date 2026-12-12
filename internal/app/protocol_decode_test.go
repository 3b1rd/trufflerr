package app

import (
	"encoding/binary"
	"net"
	"testing"
)

func dnsQuestion(domain string, qtype uint16) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x1234)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], 1)
	for _, label := range splitDNSLabels(domain) {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return message
}

func splitDNSLabels(domain string) []string {
	var labels []string
	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			labels = append(labels, domain[start:i])
			start = i + 1
		}
	}
	return labels
}

func TestDecodeDNSQueryAndResponse(t *testing.T) {
	query := dnsQuestion("example.com", 1)
	var q PacketInfo
	decodeDNS(&q, query)
	if q.DNSID != 0x1234 || q.DNSDomain != "example.com" || q.DNSQueryType != "A" || q.DNSIsResponse {
		t.Fatalf("DNS query decode = %+v", q)
	}

	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
	var r PacketInfo
	decodeDNS(&r, response)
	if !r.DNSIsResponse || r.DNSResponseCode != "NOERROR" || len(r.DNSAnswers) != 1 || r.DNSAnswers[0] != "93.184.216.34" {
		t.Fatalf("DNS response decode = %+v", r)
	}
}

func TestDecodeDNSRejectsMalformedCompression(t *testing.T) {
	message := make([]byte, 18)
	binary.BigEndian.PutUint16(message[4:6], 1)
	message[12], message[13] = 0xc0, 0x0c
	if _, _, ok := readDNSName(message, 12); ok {
		t.Fatal("self-referential DNS pointer should be rejected")
	}
}

func TestDecodeDHCPOptions(t *testing.T) {
	message := make([]byte, 240)
	message[0], message[1], message[2] = 2, 1, 6
	copy(message[28:34], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(message[16:20], net.ParseIP("192.0.2.44").To4())
	copy(message[20:24], net.ParseIP("192.0.2.1").To4())
	copy(message[236:240], []byte{99, 130, 83, 99})
	message = append(message,
		53, 1, 5,
		12, 7, 'h', 'o', 's', 't', '1', '2', '3',
		51, 4, 0, 0, 14, 16,
		54, 4, 192, 0, 2, 1,
		255,
	)
	var p PacketInfo
	p.SourceIP = "192.0.2.1"
	decodeDHCP(&p, message)
	if p.DHCPMessage != "ACK" || p.DHCPClientMAC != "02:11:22:33:44:55" || p.DHCPClientIP != "192.0.2.44" || p.DHCPServerIP != "192.0.2.1" || p.DHCPHostname != "host123" || p.DHCPLeaseSeconds != 3600 {
		t.Fatalf("DHCP decode = %+v", p)
	}
}

func TestReadDNSNameCompressionAndBounds(t *testing.T) {
	message := []byte{3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0xc0, 0}
	name, next, ok := readDNSName(message, 17)
	if !ok || name != "www.example.com" || next != 19 {
		t.Fatalf("compressed name = %q next=%d ok=%v", name, next, ok)
	}
	if _, _, ok := readDNSName(message, len(message)); ok {
		t.Fatal("out-of-range DNS name should be rejected")
	}
}

func TestDecodeDHCPDoesNotUseServerSourceIPAsClientIP(t *testing.T) {
	message := make([]byte, 240)
	message[0], message[1], message[2] = 2, 1, 6
	copy(message[28:34], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(message[20:24], net.ParseIP("192.0.2.1").To4())
	copy(message[236:240], []byte{99, 130, 83, 99})
	message = append(message, 53, 1, 2, 255)
	var p PacketInfo
	p.SourceIP = "192.0.2.1"
	decodeDHCP(&p, message)
	if p.DHCPMessage != "OFFER" || p.DHCPClientIP != "" {
		t.Fatalf("DHCP offer should not treat server source IP as client IP: %+v", p)
	}
}

func TestDecodeDHCPRequestedIPAddress(t *testing.T) {
	message := make([]byte, 240)
	message[0], message[1], message[2] = 1, 1, 6
	copy(message[28:34], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(message[236:240], []byte{99, 130, 83, 99})
	message = append(message, 53, 1, 3, 50, 4, 192, 0, 2, 44, 255)
	var p PacketInfo
	decodeDHCP(&p, message)
	if p.DHCPMessage != "REQUEST" || p.DHCPClientIP != "" || p.DHCPRequestedIP != "192.0.2.44" {
		t.Fatalf("DHCP requested IP = %+v", p)
	}
}

func testEthernetUDPMessage(sourcePort, destPort uint16, application []byte) []byte {
	frame := make([]byte, 14+20+8+len(application))
	copy(frame[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(frame[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(application)))
	ip[8], ip[9] = 64, 17
	copy(ip[12:16], net.ParseIP("192.0.2.10").To4())
	copy(ip[16:20], net.ParseIP("192.0.2.53").To4())
	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[0:2], sourcePort)
	binary.BigEndian.PutUint16(udp[2:4], destPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(application)))
	copy(frame[42:], application)
	return frame
}

func testEthernetTCPMessage(sourcePort, destPort uint16, application []byte) []byte {
	frame := make([]byte, 14+20+20+len(application))
	copy(frame[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	copy(frame[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(application)))
	ip[8], ip[9] = 64, 6
	copy(ip[12:16], net.ParseIP("192.0.2.10").To4())
	copy(ip[16:20], net.ParseIP("192.0.2.53").To4())
	tcp := frame[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], sourcePort)
	binary.BigEndian.PutUint16(tcp[2:4], destPort)
	tcp[12], tcp[13] = 5<<4, 0x18
	copy(frame[54:], application)
	return frame
}

func TestDecodeNetworkProtocolsFromEthernetFrames(t *testing.T) {
	dnsQuery := dnsQuestion("telemetry.example", 28)
	udpDNS := decodeEthernetPacketInfo(testEthernetUDPMessage(53000, 53, dnsQuery))
	if udpDNS.Protocol != "DNS" || udpDNS.TransportProtocol != "UDP" || udpDNS.DNSDomain != "telemetry.example" || udpDNS.DNSQueryType != "AAAA" {
		t.Fatalf("UDP DNS frame = %+v", udpDNS)
	}

	tcpPayload := make([]byte, 2+len(dnsQuery))
	binary.BigEndian.PutUint16(tcpPayload[:2], uint16(len(dnsQuery)))
	copy(tcpPayload[2:], dnsQuery)
	tcpDNS := decodeEthernetPacketInfo(testEthernetTCPMessage(53001, 53, tcpPayload))
	if tcpDNS.Protocol != "DNS" || tcpDNS.TransportProtocol != "TCP" || tcpDNS.DNSDomain != "telemetry.example" {
		t.Fatalf("TCP DNS frame = %+v", tcpDNS)
	}
	if !packetMatchesFilter("TCP", tcpDNS) || packetMatchesFilter("UDP", tcpDNS) {
		t.Fatal("TCP DNS frame should match TCP only")
	}

	arp := make([]byte, 14+28)
	copy(arp[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(arp[6:12], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	arpPayload := arp[14:]
	binary.BigEndian.PutUint16(arpPayload[0:2], 1)
	binary.BigEndian.PutUint16(arpPayload[2:4], 0x0800)
	arpPayload[4], arpPayload[5] = 6, 4
	binary.BigEndian.PutUint16(arpPayload[6:8], 1)
	copy(arpPayload[8:14], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(arpPayload[14:18], net.ParseIP("192.0.2.10").To4())
	copy(arpPayload[24:28], net.ParseIP("192.0.2.1").To4())
	decodedARP := decodeEthernetPacketInfo(arp)
	if decodedARP.Protocol != "ARP" || decodedARP.ARPOperation != "REQUEST" || decodedARP.ARPSenderIP != "192.0.2.10" || decodedARP.ARPTargetIP != "192.0.2.1" {
		t.Fatalf("ARP frame = %+v", decodedARP)
	}
}

func TestDecodeMDNSResponseWithoutQuestion(t *testing.T) {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[2:4], 0x8400)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, 7, 'p', 'r', 'i', 'n', 't', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0)
	message = append(message, 0, 12, 0x80, 1, 0, 0, 0, 120, 0, 16)
	message = append(message, 4, '_', 'i', 'p', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0)
	var packet PacketInfo
	decodeDNS(&packet, message)
	if packet.DNSDomain != "printer.local" || packet.DNSQueryType != "PTR" || len(packet.DNSAnswers) != 1 || packet.DNSAnswers[0] != "_ipp._tcp.local" {
		t.Fatalf("mDNS answer decode = %+v", packet)
	}
}
