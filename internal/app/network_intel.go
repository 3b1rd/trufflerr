package app

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"trufflerr/internal/storage"
)

const (
	maxLiveDevices       = 256
	maxLiveDHCP          = 128
	maxLiveDNS           = 128
	maxLiveARP           = 256
	maxLiveConversations = 256
)

type liveConversation struct {
	record            storage.ConversationRecord
	persistedAB       uint64
	persistedBA       uint64
	persistedBytesAB  uint64
	persistedBytesBA  uint64
	lastPersist       time.Time
	sawSyn            bool
	sawSynAck         bool
	sawFinalAck       bool
	synDirectionAB    bool
	synAckDirectionAB bool
}

type pendingDNS struct {
	index int
	dbID  int64
	at    time.Time
}

type networkIntelligence struct {
	mu            sync.RWMutex
	devices       map[string]storage.DeviceRecord
	dhcp          map[string]storage.DHCPLeaseRecord
	dns           []storage.DNSRecord
	dnsPending    map[string]pendingDNS
	arp           map[string]storage.ARPRecord
	ipv6          map[string]storage.IPv6ObservationRecord
	ipv6Persisted map[string]time.Time
	conversations map[string]*liveConversation
}

var liveNetwork = networkIntelligence{
	devices:       make(map[string]storage.DeviceRecord),
	dhcp:          make(map[string]storage.DHCPLeaseRecord),
	dnsPending:    make(map[string]pendingDNS),
	arp:           make(map[string]storage.ARPRecord),
	ipv6:          make(map[string]storage.IPv6ObservationRecord),
	ipv6Persisted: make(map[string]time.Time),
	conversations: make(map[string]*liveConversation),
}

func resetNetworkIntelligence() {
	liveNetwork.mu.Lock()
	liveNetwork.devices = make(map[string]storage.DeviceRecord)
	liveNetwork.dhcp = make(map[string]storage.DHCPLeaseRecord)
	liveNetwork.dns = nil
	liveNetwork.dnsPending = make(map[string]pendingDNS)
	liveNetwork.arp = make(map[string]storage.ARPRecord)
	liveNetwork.ipv6 = make(map[string]storage.IPv6ObservationRecord)
	liveNetwork.ipv6Persisted = make(map[string]time.Time)
	liveNetwork.conversations = make(map[string]*liveConversation)
	liveNetwork.mu.Unlock()
}

func observeNetworkPacket(info PacketInfo, iface, pcapFile string) {
	at := info.At
	if at.IsZero() {
		at = time.Now()
	}
	observeDevice(info.SourceMAC, info.SourceIP, "", iface, pcapFile, at)
	observeDevice(info.DestMAC, info.DestIP, "", iface, pcapFile, at)

	if info.DHCPMessage != "" && info.DHCPClientMAC != "" {
		observeDHCP(info, iface, pcapFile, at)
	}
	if info.DNSDomain != "" {
		observeDNS(info, iface, pcapFile, at)
	}
	if info.ARPOperation != "" && info.ARPSenderIP != "" && info.ARPSenderMAC != "" {
		observeARP(info, iface, pcapFile, at)
	}
	if info.ICMPv6Type != "" || info.DHCPv6Message != "" {
		observeIPv6Packet(info, iface, pcapFile, at)
	}
	if info.TransportProtocol == "TCP" || info.TransportProtocol == "UDP" {
		if info.HasPorts && info.SourceIP != "" && info.DestIP != "" {
			observeConversation(info, iface, pcapFile, at)
		}
	}
}

func observeDevice(mac, ip, hostname, iface, pcapFile string, at time.Time) {
	if !isUnicastMAC(mac) {
		return
	}
	parsed, err := net.ParseMAC(mac)
	if err != nil || len(parsed) != 6 {
		return
	}
	var address [6]byte
	copy(address[:], parsed)
	vendor, _ := storage.LookupVendor(address)
	liveNetwork.mu.Lock()
	device, exists := liveNetwork.devices[mac]
	if !exists {
		device = storage.DeviceRecord{MAC: mac, FirstSeen: at, NewSince: at, LastCountedAt: at, Sightings: 1}
	} else if device.LastCountedAt.IsZero() || at.Sub(device.LastCountedAt) >= 5*time.Second {
		device.Sightings++
		device.LastCountedAt = at
	}
	if ip != "" && ip != "0.0.0.0" && ip != "::" {
		device.LastIP = ip
	}
	if hostname != "" {
		device.Hostname = hostname
	}
	if vendor != "" {
		device.Vendor = vendor
	}
	if iface != "" {
		device.Interface = iface
	}
	device.LastSeen = at
	device.PCAPFile = pcapFile
	liveNetwork.devices[mac] = device
	trimOldestDevices(liveNetwork.devices, maxLiveDevices)
	liveNetwork.mu.Unlock()

	if vendor != "" {
		vendorIndex.NoteVendorSighting(vendor)
	}
	if globalIndexDB != nil {
		if err := globalIndexDB.RecordDeviceObservation(mac, ip, vendor, hostname, iface, pcapFile); err != nil {
			logNetworkStoreError("device", err)
		}
	}
}

func trimOldestDevices(items map[string]storage.DeviceRecord, limit int) {
	if len(items) <= limit {
		return
	}
	oldestMAC := ""
	var oldest time.Time
	for mac, item := range items {
		if oldestMAC == "" || item.LastSeen.Before(oldest) {
			oldestMAC, oldest = mac, item.LastSeen
		}
	}
	delete(items, oldestMAC)
}

func observeDHCP(info PacketInfo, iface, pcapFile string, at time.Time) {
	key := strings.ToLower(info.DHCPClientMAC) + "|" + iface
	record := storage.DHCPLeaseRecord{
		ClientMAC: info.DHCPClientMAC, ClientIP: info.DHCPClientIP,
		RequestedIP: info.DHCPRequestedIP, ServerIP: info.DHCPServerIP, Hostname: info.DHCPHostname,
		Message: info.DHCPMessage, LeaseSeconds: info.DHCPLeaseSeconds,
		Interface: iface, FirstSeen: at, LastSeen: at, PCAPFile: pcapFile,
	}
	liveNetwork.mu.Lock()
	if old, ok := liveNetwork.dhcp[key]; ok {
		record.FirstSeen = old.FirstSeen
		if record.ClientIP == "" {
			record.ClientIP = old.ClientIP
		}
		if record.RequestedIP == "" {
			record.RequestedIP = old.RequestedIP
		}
		if record.ServerIP == "" {
			record.ServerIP = old.ServerIP
		}
		if record.Hostname == "" {
			record.Hostname = old.Hostname
		}
		if record.LeaseSeconds == 0 {
			record.LeaseSeconds = old.LeaseSeconds
		}
	}
	liveNetwork.dhcp[key] = record
	if len(liveNetwork.dhcp) > maxLiveDHCP {
		trimOldestDHCP(liveNetwork.dhcp)
	}
	liveNetwork.mu.Unlock()

	if record.ClientIP != "" || record.Hostname != "" {
		observeDevice(record.ClientMAC, record.ClientIP, record.Hostname, iface, pcapFile, at)
		if globalIndexDB != nil {
			if err := globalIndexDB.UpdateDeviceIdentity(record.ClientMAC, record.ClientIP, "", record.Hostname, iface, pcapFile); err != nil {
				logNetworkStoreError("DHCP device identity", err)
			}
		}
	}
	if globalIndexDB != nil {
		if err := globalIndexDB.RecordDHCPLease(record); err != nil {
			logNetworkStoreError("DHCP", err)
		}
	}
}

func trimOldestDHCP(items map[string]storage.DHCPLeaseRecord) {
	oldestKey := ""
	var oldest time.Time
	for key, item := range items {
		if oldestKey == "" || item.LastSeen.Before(oldest) {
			oldestKey, oldest = key, item.LastSeen
		}
	}
	delete(items, oldestKey)
}

func observeIPv6Packet(info PacketInfo, iface, pcapFile string, at time.Time) {
	if info.DHCPv6Message != "" {
		address := info.DHCPv6Address
		if address == "" {
			address = info.SourceIP
		}
		if address == "" {
			address = "::"
		}
		mac := info.DHCPv6ClientMAC
		if mac == "" {
			mac = info.SourceMAC
		}
		parts := make([]string, 0, 3)
		if info.DHCPv6Transaction != "" {
			parts = append(parts, "xid="+info.DHCPv6Transaction)
		}
		if info.DHCPv6ClientDUID != "" {
			parts = append(parts, "client-duid="+info.DHCPv6ClientDUID)
		}
		if info.DHCPv6Hostname != "" {
			parts = append(parts, "hostname="+info.DHCPv6Hostname)
		}
		if info.DHCPv6ServerDUID != "" {
			parts = append(parts, "server-duid="+info.DHCPv6ServerDUID)
		}
		observeIPv6Record(storage.IPv6ObservationRecord{
			Kind: "DHCPv6 " + info.DHCPv6Message, Address: address, MAC: mac,
			Detail: strings.Join(parts, " "), Interface: iface, FirstSeen: at,
			LastSeen: at, PCAPFile: pcapFile, Count: 1,
		}, at)
		return
	}

	kind := info.ICMPv6Type
	address := info.SourceIP
	mac := info.IPv6LinkMAC
	if mac == "" {
		mac = info.SourceMAC
	}
	detail := ""
	switch info.ICMPv6Type {
	case "NEIGHBOR SOLICITATION":
		if info.IPv6Target != "" {
			address = info.IPv6Target
			detail = "target=" + info.IPv6Target
		}
		if info.SourceIP != "" {
			if detail != "" {
				detail += " "
			}
			detail += "source=" + info.SourceIP
		}
	case "NEIGHBOR ADVERTISEMENT":
		address = info.IPv6Target
		if address == "" {
			address = info.SourceIP
		}
	case "ROUTER ADVERTISEMENT", "ROUTER SOLICITATION":
		if address == "" {
			address = "::"
		}
	case "REDIRECT":
		address = info.IPv6Target
	default:
		return
	}
	if address == "" {
		return
	}
	observeIPv6Record(storage.IPv6ObservationRecord{
		Kind: kind, Address: address, MAC: mac, Detail: detail,
		Interface: iface, FirstSeen: at, LastSeen: at, PCAPFile: pcapFile, Count: 1,
	}, at)
}

func observeIPv6Record(record storage.IPv6ObservationRecord, at time.Time) {
	key := record.Kind + "|" + record.Address + "|" + record.Interface
	persist := false
	liveNetwork.mu.Lock()
	if previous, ok := liveNetwork.ipv6[key]; ok {
		record.FirstSeen = previous.FirstSeen
		record.Count = previous.Count + 1
	} else if len(liveNetwork.ipv6) >= maxLiveDevices {
		oldestKey := ""
		var oldest time.Time
		for currentKey, current := range liveNetwork.ipv6 {
			if oldestKey == "" || current.LastSeen.Before(oldest) {
				oldestKey, oldest = currentKey, current.LastSeen
			}
		}
		delete(liveNetwork.ipv6, oldestKey)
		delete(liveNetwork.ipv6Persisted, oldestKey)
	}
	if record.FirstSeen.IsZero() {
		record.FirstSeen = at
	}
	record.LastSeen = at
	liveNetwork.ipv6[key] = record
	lastPersist := liveNetwork.ipv6Persisted[key]
	if lastPersist.IsZero() || at.Sub(lastPersist) >= 2*time.Second {
		liveNetwork.ipv6Persisted[key] = at
		persist = true
	}
	liveNetwork.mu.Unlock()

	if persist && globalIndexDB != nil {
		if err := globalIndexDB.RecordIPv6Observation(record); err != nil {
			logNetworkStoreError("IPv6 observation", err)
		}
	}
}

func dnsPendingKey(iface, clientIP, serverIP string, id uint16, domain, queryType string) string {
	return fmt.Sprintf("%s|%s|%s|%d|%s|%s", iface, clientIP, serverIP, id, strings.ToLower(domain), queryType)
}

func observeDNS(info PacketInfo, iface, pcapFile string, at time.Time) {
	answers := strings.Join(info.DNSAnswers, ", ")
	if !info.DNSIsResponse {
		record := storage.DNSRecord{
			DNSID: info.DNSID, ClientIP: info.SourceIP, ServerIP: info.DestIP,
			Domain: info.DNSDomain, QueryType: info.DNSQueryType,
			Interface: iface, FirstSeen: at, LastSeen: at, PCAPFile: pcapFile,
		}
		dbID := int64(0)
		if globalIndexDB != nil {
			var err error
			dbID, err = globalIndexDB.RecordDNSQuery(record)
			if err != nil {
				logNetworkStoreError("DNS query", err)
			}
		}
		liveNetwork.mu.Lock()
		liveNetwork.dns = append(liveNetwork.dns, record)
		if len(liveNetwork.dns) > maxLiveDNS {
			drop := len(liveNetwork.dns) - maxLiveDNS
			liveNetwork.dns = append([]storage.DNSRecord(nil), liveNetwork.dns[drop:]...)
			for pendingKey, pendingValue := range liveNetwork.dnsPending {
				if pendingValue.index < drop {
					delete(liveNetwork.dnsPending, pendingKey)
					continue
				}
				pendingValue.index -= drop
				liveNetwork.dnsPending[pendingKey] = pendingValue
			}
		}
		index := len(liveNetwork.dns) - 1
		liveNetwork.dnsPending[dnsPendingKey(iface, info.SourceIP, info.DestIP, info.DNSID, info.DNSDomain, info.DNSQueryType)] = pendingDNS{index: index, dbID: dbID, at: at}
		prunePendingDNS(liveNetwork.dnsPending, at)
		liveNetwork.mu.Unlock()
		return
	}

	key := dnsPendingKey(iface, info.DestIP, info.SourceIP, info.DNSID, info.DNSDomain, info.DNSQueryType)
	liveNetwork.mu.Lock()
	pending, found := liveNetwork.dnsPending[key]
	if found && pending.index >= 0 && pending.index < len(liveNetwork.dns) {
		record := &liveNetwork.dns[pending.index]
		record.Answers = answers
		record.ResponseCode = info.DNSResponseCode
		record.ResponseMS = at.Sub(pending.at).Milliseconds()
		record.IsResponse = true
		record.LastSeen = at
		record.PCAPFile = pcapFile
		delete(liveNetwork.dnsPending, key)
	}
	liveNetwork.mu.Unlock()

	if found && globalIndexDB != nil {
		if err := globalIndexDB.CompleteDNSQuery(pending.dbID, answers, info.DNSResponseCode, at.Sub(pending.at).Milliseconds(), pcapFile); err != nil {
			logNetworkStoreError("DNS response", err)
		}
	} else if globalIndexDB != nil {
		record := storage.DNSRecord{
			DNSID: info.DNSID, ClientIP: info.DestIP, ServerIP: info.SourceIP,
			Domain: info.DNSDomain, QueryType: info.DNSQueryType, Answers: answers,
			ResponseCode: info.DNSResponseCode, IsResponse: true, Interface: iface,
			FirstSeen: at, LastSeen: at, PCAPFile: pcapFile,
		}
		if err := globalIndexDB.RecordDNSResponse(record); err != nil {
			logNetworkStoreError("DNS response", err)
		}
	}
}

func prunePendingDNS(items map[string]pendingDNS, now time.Time) {
	for key, value := range items {
		if now.Sub(value.at) > 30*time.Second {
			delete(items, key)
		}
	}
	if len(items) > 512 {
		for key := range items {
			delete(items, key)
			if len(items) <= 384 {
				break
			}
		}
	}
}

func observeARP(info PacketInfo, iface, pcapFile string, at time.Time) {
	var parsed net.HardwareAddr
	parsed, err := net.ParseMAC(info.ARPSenderMAC)
	if err != nil || len(parsed) != 6 || !isUnicastMAC(info.ARPSenderMAC) {
		return
	}
	var raw [6]byte
	copy(raw[:], parsed)
	vendor, _ := storage.LookupVendor(raw)
	key := info.ARPSenderIP + "|" + iface
	liveNetwork.mu.Lock()
	record := storage.ARPRecord{
		IP: info.ARPSenderIP, MAC: info.ARPSenderMAC, Vendor: vendor,
		Operation: info.ARPOperation, Interface: iface, FirstSeen: at,
		LastSeen: at, PCAPFile: pcapFile,
	}
	if previous, ok := liveNetwork.arp[key]; ok {
		record.FirstSeen = previous.FirstSeen
		record.Conflict = previous.Conflict || previous.MAC != record.MAC
		if previous.MAC != record.MAC {
			record.Previous = previous.MAC
		}
		if record.Vendor == "" {
			record.Vendor = previous.Vendor
		}
	}
	liveNetwork.arp[key] = record
	if len(liveNetwork.arp) > maxLiveARP {
		trimOldestARP(liveNetwork.arp)
	}
	liveNetwork.mu.Unlock()
	if globalIndexDB != nil {
		if err := globalIndexDB.RecordARPObservation(record); err != nil {
			logNetworkStoreError("ARP", err)
		}
	}
}

func trimOldestARP(items map[string]storage.ARPRecord) {
	oldestKey := ""
	var oldest time.Time
	for key, item := range items {
		if oldestKey == "" || item.LastSeen.Before(oldest) {
			oldestKey, oldest = key, item.LastSeen
		}
	}
	delete(items, oldestKey)
}

func observeConversation(info PacketInfo, iface, pcapFile string, at time.Time) {
	source := net.JoinHostPort(info.SourceIP, itoa(int(info.SourcePort)))
	destination := net.JoinHostPort(info.DestIP, itoa(int(info.DestPort)))
	endpointA, endpointB := source, destination
	directionAB := true
	if endpointB < endpointA {
		endpointA, endpointB = endpointB, endpointA
		directionAB = false
	}
	key := info.TransportProtocol + "|" + iface + "|" + endpointA + "|" + endpointB
	liveNetwork.mu.Lock()
	flow := liveNetwork.conversations[key]
	if flow == nil {
		flow = &liveConversation{record: storage.ConversationRecord{
			Protocol: info.TransportProtocol, EndpointA: endpointA, EndpointB: endpointB,
			Interface: iface, FirstSeen: at, LastSeen: at, State: "ACTIVE", PCAPFile: pcapFile,
		}}
		liveNetwork.conversations[key] = flow
	}
	packetBytes := uint64(0)
	if info.Length > 0 {
		packetBytes = uint64(info.Length)
	}
	if directionAB {
		flow.record.PacketsAB++
		flow.record.BytesAB += packetBytes
	} else {
		flow.record.PacketsBA++
		flow.record.BytesBA += packetBytes
	}
	flow.record.LastSeen = at
	flow.record.PCAPFile = pcapFile
	if info.TransportProtocol == "TCP" {
		updateTCPState(flow, info.TCPFlags, directionAB)
	}
	var evicted *liveConversation
	if len(liveNetwork.conversations) > maxLiveConversations {
		evicted = trimOldestConversations(liveNetwork.conversations)
	}
	liveNetwork.mu.Unlock()
	if evicted != nil {
		persistEvictedConversation(evicted)
	}
}

func updateTCPState(flow *liveConversation, flags uint8, directionAB bool) {
	if flags&0x02 != 0 {
		if flags&0x10 != 0 {
			flow.sawSynAck = true
			flow.synAckDirectionAB = directionAB
		} else {
			flow.sawSyn = true
			flow.synDirectionAB = directionAB
		}
	}
	if flags&0x10 != 0 && flags&0x02 == 0 && flow.sawSyn && flow.sawSynAck && directionAB == flow.synDirectionAB {
		flow.sawFinalAck = true
	}
	switch {
	case flags&0x04 != 0:
		flow.record.State = "RST"
	case flags&0x01 != 0:
		flow.record.State = "FIN"
	case flow.sawSyn && flow.sawSynAck && flow.synDirectionAB != flow.synAckDirectionAB && flow.sawFinalAck:
		flow.record.State = "EST"
	case flags&0x02 != 0 && flags&0x10 != 0:
		flow.record.State = "SYN-ACK"
	case flags&0x02 != 0:
		flow.record.State = "SYN"
	default:
		if flow.record.State == "" {
			flow.record.State = "ACTIVE"
		}
	}
}

func trimOldestConversations(items map[string]*liveConversation) *liveConversation {
	oldestKey := ""
	var oldest time.Time
	for key, item := range items {
		if oldestKey == "" || item.record.LastSeen.Before(oldest) {
			oldestKey, oldest = key, item.record.LastSeen
		}
	}
	evicted := items[oldestKey]
	delete(items, oldestKey)
	return evicted
}

func persistEvictedConversation(flow *liveConversation) {
	if globalIndexDB == nil || flow == nil {
		return
	}
	packetsAB := flow.record.PacketsAB - flow.persistedAB
	packetsBA := flow.record.PacketsBA - flow.persistedBA
	bytesAB := flow.record.BytesAB - flow.persistedBytesAB
	bytesBA := flow.record.BytesBA - flow.persistedBytesBA
	if packetsAB == 0 && packetsBA == 0 {
		return
	}
	if err := globalIndexDB.RecordConversationDelta(flow.record, packetsAB, packetsBA, bytesAB, bytesBA); err != nil {
		logNetworkStoreError("conversation eviction", err)
	}
}

func flushNetworkIntelligence() {
	if globalIndexDB == nil {
		return
	}
	now := time.Now()
	type pendingWrite struct {
		key                  string
		record               storage.ConversationRecord
		packetsAB, packetsBA uint64
		bytesAB, bytesBA     uint64
	}
	var writes []pendingWrite
	liveNetwork.mu.Lock()
	for key, flow := range liveNetwork.conversations {
		if !flow.lastPersist.IsZero() && now.Sub(flow.lastPersist) < 2*time.Second {
			continue
		}
		deltaAB := flow.record.PacketsAB - flow.persistedAB
		deltaBA := flow.record.PacketsBA - flow.persistedBA
		deltaBytesAB := flow.record.BytesAB - flow.persistedBytesAB
		deltaBytesBA := flow.record.BytesBA - flow.persistedBytesBA
		if deltaAB == 0 && deltaBA == 0 {
			continue
		}
		writes = append(writes, pendingWrite{
			key: key, record: flow.record,
			packetsAB: deltaAB, packetsBA: deltaBA,
			bytesAB: deltaBytesAB, bytesBA: deltaBytesBA,
		})
		flow.lastPersist = now
	}
	liveNetwork.mu.Unlock()
	for _, write := range writes {
		if err := globalIndexDB.RecordConversationDelta(write.record, write.packetsAB, write.packetsBA, write.bytesAB, write.bytesBA); err != nil {
			logNetworkStoreError("conversation", err)
			continue
		}
		liveNetwork.mu.Lock()
		if flow := liveNetwork.conversations[write.key]; flow != nil {
			flow.persistedAB += write.packetsAB
			flow.persistedBA += write.packetsBA
			flow.persistedBytesAB += write.bytesAB
			flow.persistedBytesBA += write.bytesBA
		}
		liveNetwork.mu.Unlock()
	}
	if err := globalIndexDB.PruneNetworkHistory(); err != nil {
		logNetworkStoreError("history prune", err)
	}
}

func logNetworkStoreError(kind string, err error) {
	if err != nil {
		fmt.Printf("network index %s: %v\n", kind, err)
	}
}

func networkDeviceRecords(limit int) []storage.DeviceRecord {
	items := make(map[string]storage.DeviceRecord)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListDevices(limit)
		if err == nil {
			for _, item := range rows {
				items[item.MAC] = item
			}
		}
	}
	liveNetwork.mu.RLock()
	for key, item := range liveNetwork.devices {
		if previous, ok := items[key]; ok {
			if previous.FirstSeen.IsZero() || (!item.FirstSeen.IsZero() && item.FirstSeen.Before(previous.FirstSeen)) {
				item.FirstSeen = previous.FirstSeen
			}
			if item.Sightings < previous.Sightings {
				item.Sightings = previous.Sightings
			}
			if item.Hostname == "" {
				item.Hostname = previous.Hostname
			}
			if item.LastIP == "" {
				item.LastIP = previous.LastIP
			}
		}
		items[key] = item
	}
	liveNetwork.mu.RUnlock()
	return sortedValues(items, limit, func(a, b storage.DeviceRecord) bool { return a.LastSeen.After(b.LastSeen) })
}

func networkDHCPRecords(limit int) []storage.DHCPLeaseRecord {
	items := make(map[string]storage.DHCPLeaseRecord)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListDHCPLeases(limit)
		if err == nil {
			for _, item := range rows {
				items[item.ClientMAC+"|"+item.Interface] = item
			}
		}
	}
	liveNetwork.mu.RLock()
	for key, item := range liveNetwork.dhcp {
		if previous, ok := items[key]; ok {
			if item.FirstSeen.IsZero() || (!previous.FirstSeen.IsZero() && previous.FirstSeen.Before(item.FirstSeen)) {
				item.FirstSeen = previous.FirstSeen
			}
			if item.ClientIP == "" {
				item.ClientIP = previous.ClientIP
			}
			if item.RequestedIP == "" {
				item.RequestedIP = previous.RequestedIP
			}
			if item.ServerIP == "" {
				item.ServerIP = previous.ServerIP
			}
			if item.Hostname == "" {
				item.Hostname = previous.Hostname
			}
			if item.LeaseSeconds == 0 {
				item.LeaseSeconds = previous.LeaseSeconds
			}
		}
		items[key] = item
	}
	liveNetwork.mu.RUnlock()
	return sortedValues(items, limit, func(a, b storage.DHCPLeaseRecord) bool { return a.LastSeen.After(b.LastSeen) })
}

func networkDNSRecords(limit int) []storage.DNSRecord {
	items := make([]storage.DNSRecord, 0, limit)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListDNSQueries(limit)
		if err == nil {
			items = append(items, rows...)
		}
	}
	liveNetwork.mu.RLock()
	live := append([]storage.DNSRecord(nil), liveNetwork.dns...)
	liveNetwork.mu.RUnlock()
	for _, record := range live {
		found := false
		for i := range items {
			if items[i].DNSID == record.DNSID && items[i].Domain == record.Domain && items[i].Interface == record.Interface && items[i].FirstSeen.Equal(record.FirstSeen) {
				items[i] = record
				found = true
				break
			}
		}
		if !found {
			items = append(items, record)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].FirstSeen.After(items[j].FirstSeen) })
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

func networkARPRecords(limit int) []storage.ARPRecord {
	items := make(map[string]storage.ARPRecord)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListARPEntries(limit)
		if err == nil {
			for _, item := range rows {
				items[item.IP+"|"+item.Interface] = item
			}
		}
	}
	liveNetwork.mu.RLock()
	for key, item := range liveNetwork.arp {
		if previous, ok := items[key]; ok {
			if item.FirstSeen.IsZero() || (!previous.FirstSeen.IsZero() && previous.FirstSeen.Before(item.FirstSeen)) {
				item.FirstSeen = previous.FirstSeen
			}
			item.Conflict = item.Conflict || previous.Conflict
			if item.Previous == "" {
				item.Previous = previous.Previous
			}
		}
		items[key] = item
	}
	liveNetwork.mu.RUnlock()
	return sortedValues(items, limit, func(a, b storage.ARPRecord) bool { return a.LastSeen.After(b.LastSeen) })
}

func networkIPv6Records(limit int) []storage.IPv6ObservationRecord {
	items := make(map[string]storage.IPv6ObservationRecord)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListIPv6Observations(limit)
		if err == nil {
			for _, item := range rows {
				items[item.Kind+"|"+item.Address+"|"+item.Interface] = item
			}
		}
	}
	liveNetwork.mu.RLock()
	for key, item := range liveNetwork.ipv6 {
		if previous, ok := items[key]; ok {
			if item.FirstSeen.IsZero() || (!previous.FirstSeen.IsZero() && previous.FirstSeen.Before(item.FirstSeen)) {
				item.FirstSeen = previous.FirstSeen
			}
			if item.Count < previous.Count {
				item.Count = previous.Count
			}
		}
		items[key] = item
	}
	liveNetwork.mu.RUnlock()
	return sortedValues(items, limit, func(a, b storage.IPv6ObservationRecord) bool { return a.LastSeen.After(b.LastSeen) })
}

func networkConversationRecords(limit int) []storage.ConversationRecord {
	items := make(map[string]storage.ConversationRecord)
	if globalIndexDB != nil {
		rows, err := globalIndexDB.ListConversations(limit)
		if err == nil {
			for _, item := range rows {
				items[conversationKey(item)] = item
			}
		}
	}
	liveNetwork.mu.RLock()
	for key, item := range liveNetwork.conversations {
		record := item.record
		if previous, ok := items[key]; ok {
			record.PacketsAB = previous.PacketsAB + (record.PacketsAB - item.persistedAB)
			record.PacketsBA = previous.PacketsBA + (record.PacketsBA - item.persistedBA)
			record.BytesAB = previous.BytesAB + (record.BytesAB - item.persistedBytesAB)
			record.BytesBA = previous.BytesBA + (record.BytesBA - item.persistedBytesBA)
			if !previous.FirstSeen.IsZero() && (record.FirstSeen.IsZero() || previous.FirstSeen.Before(record.FirstSeen)) {
				record.FirstSeen = previous.FirstSeen
			}
			if previous.LastSeen.After(record.LastSeen) {
				record.LastSeen = previous.LastSeen
			}
		}
		items[key] = record
	}
	liveNetwork.mu.RUnlock()
	return sortedValues(items, limit, func(a, b storage.ConversationRecord) bool { return a.LastSeen.After(b.LastSeen) })
}

func conversationKey(item storage.ConversationRecord) string {
	return item.Protocol + "|" + item.Interface + "|" + item.EndpointA + "|" + item.EndpointB
}

func sortedValues[T any](items map[string]T, limit int, less func(T, T) bool) []T {
	out := make([]T, 0, len(items))
	for _, item := range items {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
