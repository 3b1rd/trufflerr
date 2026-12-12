package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"trufflerr/internal/storage"
)

func TestNetworkIntelligenceTracksDevicesAndConversations(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	at := time.Now()
	first := PacketInfo{
		At: at, Length: 100, SourceMAC: "02:00:00:00:00:01", DestMAC: "02:00:00:00:00:02",
		SourceIP: "192.0.2.10", DestIP: "198.51.100.20", SourcePort: 50000, DestPort: 443,
		HasPorts: true, TransportProtocol: "TCP", TCPFlags: 0x02,
	}
	observeNetworkPacket(first, "eth0", "capture.pcapng")
	second := first
	second.At = at.Add(10 * time.Millisecond)
	second.SourceMAC, second.DestMAC = first.DestMAC, first.SourceMAC
	second.SourceIP, second.DestIP = first.DestIP, first.SourceIP
	second.SourcePort, second.DestPort = first.DestPort, first.SourcePort
	second.TCPFlags = 0x12
	observeNetworkPacket(second, "eth0", "capture.pcapng")
	third := first
	third.At = at.Add(20 * time.Millisecond)
	third.TCPFlags = 0x10
	observeNetworkPacket(third, "eth0", "capture.pcapng")

	devices := networkDeviceRecords(10)
	if len(devices) != 2 {
		t.Fatalf("device count = %d, want 2", len(devices))
	}
	flows := networkConversationRecords(10)
	if len(flows) != 1 {
		t.Fatalf("conversation count = %d, want 1", len(flows))
	}
	if flows[0].PacketsAB != 2 || flows[0].PacketsBA != 1 || flows[0].State != "EST" {
		t.Fatalf("conversation stats = %+v", flows[0])
	}
	for _, device := range devices {
		if device.Sightings != 1 {
			t.Fatalf("device sightings should be interval-sampled, got %+v", device)
		}
		if device.NewSince.IsZero() {
			t.Fatalf("newly observed device has no session timestamp: %+v", device)
		}
	}
}

func TestNetworkIntelligenceCorrelatesDNSAndTracksARPChanges(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	at := time.Now()
	query := PacketInfo{
		At: at, SourceIP: "192.0.2.10", DestIP: "192.0.2.1", DNSID: 0x1234,
		DNSDomain: "example.com", DNSQueryType: "A",
	}
	observeNetworkPacket(query, "eth0", "capture.pcapng")
	response := PacketInfo{
		At: at.Add(25 * time.Millisecond), SourceIP: "192.0.2.1", DestIP: "192.0.2.10",
		DNSID: 0x1234, DNSDomain: "example.com", DNSQueryType: "A", DNSIsResponse: true,
		DNSResponseCode: "NOERROR", DNSAnswers: []string{"93.184.216.34"},
	}
	observeNetworkPacket(response, "eth0", "capture.pcapng")
	dns := networkDNSRecords(10)
	if len(dns) != 1 || !dns[0].IsResponse || dns[0].ResponseMS != 25 || dns[0].Answers != "93.184.216.34" {
		t.Fatalf("DNS observations = %+v", dns)
	}

	arp := PacketInfo{At: at, ARPOperation: "REPLY", ARPSenderIP: "192.0.2.20", ARPSenderMAC: "02:00:00:00:00:20"}
	observeNetworkPacket(arp, "eth0", "capture.pcapng")
	arp.At = at.Add(time.Second)
	arp.ARPSenderMAC = "02:00:00:00:00:21"
	observeNetworkPacket(arp, "eth0", "capture.pcapng")
	entries := networkARPRecords(10)
	if len(entries) != 1 || !entries[0].Conflict || entries[0].Previous != "02:00:00:00:00:20" {
		t.Fatalf("ARP observations = %+v", entries)
	}
}

func TestNetworkIntelligenceStoresDHCPLeaseAndHostname(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	info := PacketInfo{
		At: time.Now(), SourceMAC: "02:11:22:33:44:55", SourceIP: "0.0.0.0",
		DHCPMessage: "ACK", DHCPClientMAC: "02:11:22:33:44:55", DHCPClientIP: "192.0.2.55",
		DHCPRequestedIP: "192.0.2.55", DHCPServerIP: "192.0.2.1", DHCPHostname: "sensor-one", DHCPLeaseSeconds: 3600,
	}
	observeNetworkPacket(info, "eth0", "capture.pcapng")
	leases := networkDHCPRecords(10)
	if len(leases) != 1 || leases[0].Hostname != "sensor-one" || leases[0].ClientIP != "192.0.2.55" || leases[0].RequestedIP != "192.0.2.55" || leases[0].LeaseSeconds != 3600 {
		t.Fatalf("DHCP records = %+v", leases)
	}
	devices := networkDeviceRecords(10)
	if len(devices) != 1 || devices[0].Hostname != "sensor-one" || devices[0].LastIP != "192.0.2.55" {
		t.Fatalf("device record = %+v", devices)
	}
}

func TestTCPFilterIncludesDNSOverTCP(t *testing.T) {
	p := PacketInfo{Protocol: "DNS", TransportProtocol: "TCP"}
	if !packetMatchesFilter("TCP", p) {
		t.Fatal("TCP filter should include DNS carried over TCP")
	}
	p.TransportProtocol = "UDP"
	if packetMatchesFilter("TCP", p) || !packetMatchesFilter("UDP", p) {
		t.Fatal("transport filters should follow the actual transport protocol")
	}
}

func TestTCPStateRequiresReverseHandshakeDirection(t *testing.T) {
	flow := &liveConversation{record: storage.ConversationRecord{State: "ACTIVE"}}
	updateTCPState(flow, 0x02, true)
	updateTCPState(flow, 0x12, true)
	updateTCPState(flow, 0x10, true)
	if flow.record.State == "EST" {
		t.Fatal("same-direction SYN/SYN-ACK must not be classified as established")
	}
	updateTCPState(flow, 0x12, false)
	updateTCPState(flow, 0x10, true)
	if flow.record.State != "EST" {
		t.Fatalf("valid three-way handshake state = %q, want EST", flow.record.State)
	}
}

func TestDNSPendingIndexesRemainValidWhenLiveHistoryTrims(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	at := time.Now()
	for i := 0; i < maxLiveDNS+1; i++ {
		query := PacketInfo{
			At:       at.Add(time.Duration(i) * time.Millisecond),
			SourceIP: "192.0.2.10", DestIP: "192.0.2.53",
			DNSID: uint16(i + 1), DNSDomain: fmt.Sprintf("host-%d.example", i), DNSQueryType: "A",
		}
		observeNetworkPacket(query, "eth0", "capture.pcapng")
	}
	response := PacketInfo{
		At: at.Add(2 * time.Second), SourceIP: "192.0.2.53", DestIP: "192.0.2.10",
		DNSID: uint16(maxLiveDNS + 1), DNSDomain: fmt.Sprintf("host-%d.example", maxLiveDNS),
		DNSQueryType: "A", DNSIsResponse: true, DNSResponseCode: "NOERROR",
		DNSAnswers: []string{"192.0.2.99"},
	}
	observeNetworkPacket(response, "eth0", "capture.pcapng")
	for _, record := range networkDNSRecords(maxLiveDNS) {
		if record.Domain == fmt.Sprintf("host-%d.example", maxLiveDNS) {
			if !record.IsResponse || record.Answers != "192.0.2.99" {
				t.Fatalf("latest DNS record was not correlated after trim: %+v", record)
			}
			return
		}
	}
	t.Fatal("latest DNS query was not retained")
}

func TestDHCPAssignedAddressUpdatesDeviceWithoutHostname(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	info := PacketInfo{
		At: time.Now(), SourceMAC: "02:11:22:33:44:55", SourceIP: "0.0.0.0",
		DHCPMessage: "ACK", DHCPClientMAC: "02:11:22:33:44:55", DHCPClientIP: "192.0.2.55",
	}
	observeNetworkPacket(info, "eth0", "capture.pcapng")
	devices := networkDeviceRecords(10)
	if len(devices) != 1 || devices[0].LastIP != "192.0.2.55" {
		t.Fatalf("device should learn DHCP address without hostname: %+v", devices)
	}
	if devices[0].NewSince.IsZero() {
		t.Fatal("device should be marked as newly observed in this capture session")
	}
}

func TestDNSPendingCorrelationIncludesDomainAndType(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	at := time.Now()
	for _, domain := range []string{"one.example", "two.example"} {
		query := PacketInfo{
			At: at, SourceIP: "192.0.2.10", DestIP: "192.0.2.53",
			DNSID: 0, DNSDomain: domain, DNSQueryType: "A",
		}
		observeNetworkPacket(query, "eth0", "capture.pcapng")
	}
	response := PacketInfo{
		At: at.Add(15 * time.Millisecond), SourceIP: "192.0.2.53", DestIP: "192.0.2.10",
		DNSID: 0, DNSDomain: "one.example", DNSQueryType: "A", DNSIsResponse: true,
		DNSResponseCode: "NOERROR", DNSAnswers: []string{"192.0.2.1"},
	}
	observeNetworkPacket(response, "eth0", "capture.pcapng")
	for _, record := range networkDNSRecords(10) {
		if record.Domain == "one.example" && (!record.IsResponse || record.Answers != "192.0.2.1") {
			t.Fatalf("DNS response matched wrong request: %+v", record)
		}
		if record.Domain == "two.example" && record.IsResponse {
			t.Fatalf("DNS response should not complete another query: %+v", record)
		}
	}
}

func TestNetworkIntelligenceTracksIPv6NeighborDiscoveryAndDHCPv6(t *testing.T) {
	resetNetworkIntelligence()
	t.Cleanup(resetNetworkIntelligence)
	at := time.Now()
	observeNetworkPacket(PacketInfo{
		At: at, SourceIP: "fe80::1", SourceMAC: "02:11:22:33:44:55",
		ICMPv6Type: "NEIGHBOR SOLICITATION", IPv6Target: "fe80::2",
		IPv6LinkMAC: "02:11:22:33:44:55",
	}, "eth0", "capture.pcapng")
	observeNetworkPacket(PacketInfo{
		At: at.Add(time.Second), SourceIP: "fe80::1", SourceMAC: "02:11:22:33:44:55",
		DHCPv6Message: "SOLICIT", DHCPv6ClientMAC: "02:11:22:33:44:55",
		DHCPv6Transaction: "010203", DHCPv6Hostname: "sensor-one",
	}, "eth0", "capture.pcapng")

	records := networkIPv6Records(10)
	if len(records) != 2 {
		t.Fatalf("IPv6 observation count = %d, want 2: %+v", len(records), records)
	}
	foundNeighbor, foundDHCP := false, false
	for _, record := range records {
		switch record.Kind {
		case "NEIGHBOR SOLICITATION":
			foundNeighbor = record.Address == "fe80::2" && strings.Contains(record.Detail, "source=fe80::1")
		case "DHCPv6 SOLICIT":
			foundDHCP = record.Address == "fe80::1" && strings.Contains(record.Detail, "hostname=sensor-one")
		}
	}
	if !foundNeighbor || !foundDHCP {
		t.Fatalf("missing IPv6 neighbor or DHCPv6 history: %+v", records)
	}
}
