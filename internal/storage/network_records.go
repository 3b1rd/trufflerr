package storage

import (
	"fmt"
	"time"
)

type DeviceRecord struct {
	MAC           string
	Vendor        string
	LastIP        string
	Hostname      string
	Interface     string
	Sightings     int64
	FirstSeen     time.Time
	LastSeen      time.Time
	PCAPFile      string
	NewSince      time.Time
	LastCountedAt time.Time
}

type DHCPLeaseRecord struct {
	ClientMAC    string
	ClientIP     string
	RequestedIP  string
	ServerIP     string
	Hostname     string
	Message      string
	LeaseSeconds uint32
	Interface    string
	FirstSeen    time.Time
	LastSeen     time.Time
	PCAPFile     string
}

type DNSRecord struct {
	ID           int64
	DNSID        uint16
	ClientIP     string
	ServerIP     string
	Domain       string
	QueryType    string
	Answers      string
	ResponseCode string
	ResponseMS   int64
	IsResponse   bool
	Interface    string
	FirstSeen    time.Time
	LastSeen     time.Time
	PCAPFile     string
}

type ARPRecord struct {
	IP        string
	MAC       string
	Previous  string
	Vendor    string
	Operation string
	Interface string
	Conflict  bool
	FirstSeen time.Time
	LastSeen  time.Time
	PCAPFile  string
}

type IPv6ObservationRecord struct {
	Kind      string
	Address   string
	MAC       string
	Detail    string
	Interface string
	Count     int64
	FirstSeen time.Time
	LastSeen  time.Time
	PCAPFile  string
}

type ConversationRecord struct {
	Protocol  string
	EndpointA string
	EndpointB string
	Interface string
	PacketsAB uint64
	PacketsBA uint64
	BytesAB   uint64
	BytesBA   uint64
	State     string
	FirstSeen time.Time
	LastSeen  time.Time
	PCAPFile  string
}

func (idx *IndexDB) RecordDeviceObservation(mac, ip, vendor, hostname, iface, pcapFile string) error {
	if idx == nil || idx.db == nil || mac == "" {
		return nil
	}
	nowTime := time.Now()
	if !idx.shouldSampleDeviceMAC(mac, nowTime) {
		return nil
	}
	now := nowTime.Unix()
	_, err := idx.db.Exec(`
		INSERT INTO devices (mac, vendor, last_ip, sightings, first_seen, last_seen, pcap_file, hostname, interface)
		VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			last_ip = CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE devices.last_ip END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
			interface = CASE WHEN excluded.interface != '' THEN excluded.interface ELSE devices.interface END,
			sightings = devices.sightings + 1,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, mac, vendor, ip, now, now, pcapFile, hostname, iface)
	if err != nil {
		return fmt.Errorf("record device %s: %w", mac, err)
	}
	return nil
}

// UpdateDeviceIdentity persists DHCP-learned identity fields without counting
// another periodic device sighting or writing once per captured packet.
func (idx *IndexDB) UpdateDeviceIdentity(mac, ip, vendor, hostname, iface, pcapFile string) error {
	if idx == nil || idx.db == nil || mac == "" {
		return nil
	}
	now := time.Now().Unix()
	_, err := idx.db.Exec(`
		INSERT INTO devices (mac, vendor, last_ip, sightings, first_seen, last_seen, pcap_file, hostname, interface)
		VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			last_ip = CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE devices.last_ip END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
			interface = CASE WHEN excluded.interface != '' THEN excluded.interface ELSE devices.interface END,
			last_seen = excluded.last_seen,
			pcap_file = CASE WHEN excluded.pcap_file != '' THEN excluded.pcap_file ELSE devices.pcap_file END
	`, mac, vendor, ip, now, now, pcapFile, hostname, iface)
	if err != nil {
		return fmt.Errorf("update device identity %s: %w", mac, err)
	}
	return nil
}

func (idx *IndexDB) shouldSampleDeviceMAC(mac string, now time.Time) bool {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	parsed := parseMACKey(mac)
	if parsed == [6]byte{} {
		return false
	}
	last := idx.lastDeviceSample[parsed]
	if !last.IsZero() && now.Sub(last) < 5*time.Second {
		return false
	}
	idx.lastDeviceSample[parsed] = now
	return true
}

func (idx *IndexDB) ListDevices(limit int) ([]DeviceRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT mac, vendor, last_ip, hostname, interface, sightings, first_seen, last_seen, pcap_file FROM devices ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]DeviceRecord, 0, limit)
	for rows.Next() {
		var v DeviceRecord
		var first, last int64
		if err := rows.Scan(&v.MAC, &v.Vendor, &v.LastIP, &v.Hostname, &v.Interface, &v.Sightings, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.FirstSeen, v.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (idx *IndexDB) RecordDHCPLease(v DHCPLeaseRecord) error {
	if idx == nil || idx.db == nil || v.ClientMAC == "" {
		return nil
	}
	now := recordUnixTime(v.LastSeen)
	firstSeen := recordUnixTime(v.FirstSeen)
	if v.FirstSeen.IsZero() {
		firstSeen = now
	}
	_, err := idx.db.Exec(`
		INSERT INTO dhcp_leases (client_mac, client_ip, requested_ip, server_ip, hostname, message, lease_seconds, interface, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_mac, interface) DO UPDATE SET
			client_ip = CASE WHEN excluded.client_ip != '' THEN excluded.client_ip ELSE dhcp_leases.client_ip END,
			requested_ip = CASE WHEN excluded.requested_ip != '' THEN excluded.requested_ip ELSE dhcp_leases.requested_ip END,
			server_ip = CASE WHEN excluded.server_ip != '' THEN excluded.server_ip ELSE dhcp_leases.server_ip END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE dhcp_leases.hostname END,
			message = excluded.message,
			lease_seconds = CASE WHEN excluded.lease_seconds > 0 THEN excluded.lease_seconds ELSE dhcp_leases.lease_seconds END,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, v.ClientMAC, v.ClientIP, v.RequestedIP, v.ServerIP, v.Hostname, v.Message, v.LeaseSeconds, v.Interface, firstSeen, now, v.PCAPFile)
	if err != nil {
		return fmt.Errorf("record DHCP lease %s: %w", v.ClientMAC, err)
	}
	return nil
}

func (idx *IndexDB) ListDHCPLeases(limit int) ([]DHCPLeaseRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT client_mac, client_ip, requested_ip, server_ip, hostname, message, lease_seconds, interface, first_seen, last_seen, pcap_file FROM dhcp_leases ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]DHCPLeaseRecord, 0, limit)
	for rows.Next() {
		var v DHCPLeaseRecord
		var lease uint64
		var first, last int64
		if err := rows.Scan(&v.ClientMAC, &v.ClientIP, &v.RequestedIP, &v.ServerIP, &v.Hostname, &v.Message, &lease, &v.Interface, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.LeaseSeconds = uint32(lease)
		v.FirstSeen, v.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (idx *IndexDB) RecordDNSQuery(v DNSRecord) (int64, error) {
	if idx == nil || idx.db == nil {
		return 0, nil
	}
	firstSeen := recordUnixNano(v.FirstSeen)
	lastSeen := recordUnixNano(v.LastSeen)
	result, err := idx.db.Exec(`INSERT INTO dns_queries (dns_id, client_ip, server_ip, domain, query_type, answers, response_code, response_ms, is_response, interface, first_seen, last_seen, pcap_file) VALUES (?, ?, ?, ?, ?, '', '', 0, 0, ?, ?, ?, ?)`, v.DNSID, v.ClientIP, v.ServerIP, v.Domain, v.QueryType, v.Interface, firstSeen, lastSeen, v.PCAPFile)
	if err != nil {
		return 0, fmt.Errorf("record DNS query %s: %w", v.Domain, err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get DNS query id: %w", err)
	}
	return id, nil
}

func (idx *IndexDB) CompleteDNSQuery(id int64, answers, responseCode string, responseMS int64, pcapFile string) error {
	if idx == nil || idx.db == nil || id == 0 {
		return nil
	}
	_, err := idx.db.Exec(`UPDATE dns_queries SET answers = ?, response_code = ?, response_ms = ?, is_response = 1, last_seen = ?, pcap_file = ? WHERE id = ?`, answers, responseCode, responseMS, time.Now().UnixNano(), pcapFile, id)
	return err
}

func (idx *IndexDB) RecordDNSResponse(v DNSRecord) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	firstSeen := recordUnixNano(v.FirstSeen)
	lastSeen := recordUnixNano(v.LastSeen)
	_, err := idx.db.Exec(`INSERT INTO dns_queries (dns_id, client_ip, server_ip, domain, query_type, answers, response_code, response_ms, is_response, interface, first_seen, last_seen, pcap_file) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`, v.DNSID, v.ClientIP, v.ServerIP, v.Domain, v.QueryType, v.Answers, v.ResponseCode, v.ResponseMS, v.Interface, firstSeen, lastSeen, v.PCAPFile)
	return err
}

func (idx *IndexDB) ListDNSQueries(limit int) ([]DNSRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT id, dns_id, client_ip, server_ip, domain, query_type, answers, response_code, response_ms, is_response, interface, first_seen, last_seen, pcap_file FROM dns_queries ORDER BY first_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]DNSRecord, 0, limit)
	for rows.Next() {
		var v DNSRecord
		var dnsID uint64
		var isResponse int
		var first, last int64
		if err := rows.Scan(&v.ID, &dnsID, &v.ClientIP, &v.ServerIP, &v.Domain, &v.QueryType, &v.Answers, &v.ResponseCode, &v.ResponseMS, &isResponse, &v.Interface, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.DNSID, v.IsResponse = uint16(dnsID), isResponse != 0
		v.FirstSeen, v.LastSeen = time.Unix(0, first), time.Unix(0, last)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (idx *IndexDB) RecordARPObservation(v ARPRecord) error {
	if idx == nil || idx.db == nil || v.IP == "" || v.MAC == "" {
		return nil
	}
	now := recordUnixTime(v.LastSeen)
	firstSeen := recordUnixTime(v.FirstSeen)
	if v.FirstSeen.IsZero() {
		firstSeen = now
	}
	_, err := idx.db.Exec(`
		INSERT INTO arp_entries (ip, interface, mac, previous_mac, vendor, operation, conflict, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, '', ?, ?, 0, ?, ?, ?)
		ON CONFLICT(ip, interface) DO UPDATE SET
			previous_mac = CASE WHEN arp_entries.mac != excluded.mac THEN arp_entries.mac ELSE arp_entries.previous_mac END,
			conflict = CASE WHEN arp_entries.mac != excluded.mac THEN 1 ELSE arp_entries.conflict END,
			mac = excluded.mac,
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE arp_entries.vendor END,
			operation = excluded.operation,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, v.IP, v.Interface, v.MAC, v.Vendor, v.Operation, firstSeen, now, v.PCAPFile)
	if err != nil {
		return fmt.Errorf("record ARP %s: %w", v.IP, err)
	}
	return nil
}

func (idx *IndexDB) ListARPEntries(limit int) ([]ARPRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT ip, mac, previous_mac, vendor, operation, interface, conflict, first_seen, last_seen, pcap_file FROM arp_entries ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ARPRecord, 0, limit)
	for rows.Next() {
		var v ARPRecord
		var conflict int
		var first, last int64
		if err := rows.Scan(&v.IP, &v.MAC, &v.Previous, &v.Vendor, &v.Operation, &v.Interface, &conflict, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.Conflict = conflict != 0
		v.FirstSeen, v.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (idx *IndexDB) RecordIPv6Observation(v IPv6ObservationRecord) error {
	if idx == nil || idx.db == nil || v.Kind == "" || v.Address == "" {
		return nil
	}
	firstSeen := recordUnixTime(v.FirstSeen)
	lastSeen := recordUnixTime(v.LastSeen)
	if v.FirstSeen.IsZero() {
		firstSeen = lastSeen
	}
	if v.Count < 1 {
		v.Count = 1
	}
	_, err := idx.db.Exec(`
		INSERT INTO ipv6_observations (kind, address, mac, detail, interface, count, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, address, interface) DO UPDATE SET
			mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE ipv6_observations.mac END,
			detail = CASE WHEN excluded.detail != '' THEN excluded.detail ELSE ipv6_observations.detail END,
			count = MAX(ipv6_observations.count + 1, excluded.count),
			last_seen = excluded.last_seen,
			pcap_file = CASE WHEN excluded.pcap_file != '' THEN excluded.pcap_file ELSE ipv6_observations.pcap_file END
	`, v.Kind, v.Address, v.MAC, v.Detail, v.Interface, v.Count, firstSeen, lastSeen, v.PCAPFile)
	if err != nil {
		return fmt.Errorf("record IPv6 observation %s %s: %w", v.Kind, v.Address, err)
	}
	return nil
}

func (idx *IndexDB) ListIPv6Observations(limit int) ([]IPv6ObservationRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT kind, address, mac, detail, interface, count, first_seen, last_seen, pcap_file FROM ipv6_observations ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]IPv6ObservationRecord, 0, limit)
	for rows.Next() {
		var v IPv6ObservationRecord
		var first, last int64
		if err := rows.Scan(&v.Kind, &v.Address, &v.MAC, &v.Detail, &v.Interface, &v.Count, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.FirstSeen, v.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (idx *IndexDB) RecordConversationDelta(v ConversationRecord, packetsAB, packetsBA, bytesAB, bytesBA uint64) error {
	if idx == nil || idx.db == nil {
		return nil
	}
	now := recordUnixTime(v.LastSeen)
	firstSeen := recordUnixTime(v.FirstSeen)
	if v.FirstSeen.IsZero() {
		firstSeen = now
	}
	_, err := idx.db.Exec(`
		INSERT INTO conversations (protocol, endpoint_a, endpoint_b, interface, packets_ab, packets_ba, bytes_ab, bytes_ba, state, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(protocol, endpoint_a, endpoint_b, interface) DO UPDATE SET
			packets_ab = conversations.packets_ab + excluded.packets_ab,
			packets_ba = conversations.packets_ba + excluded.packets_ba,
			bytes_ab = conversations.bytes_ab + excluded.bytes_ab,
			bytes_ba = conversations.bytes_ba + excluded.bytes_ba,
			state = excluded.state,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, v.Protocol, v.EndpointA, v.EndpointB, v.Interface, packetsAB, packetsBA, bytesAB, bytesBA, v.State, firstSeen, now, v.PCAPFile)
	if err != nil {
		return fmt.Errorf("record conversation: %w", err)
	}
	return nil
}

func (idx *IndexDB) ListConversations(limit int) ([]ConversationRecord, error) {
	if idx == nil || idx.db == nil {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := idx.db.Query(`SELECT protocol, endpoint_a, endpoint_b, interface, packets_ab, packets_ba, bytes_ab, bytes_ba, state, first_seen, last_seen, pcap_file FROM conversations ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ConversationRecord, 0, limit)
	for rows.Next() {
		var v ConversationRecord
		var first, last int64
		if err := rows.Scan(&v.Protocol, &v.EndpointA, &v.EndpointB, &v.Interface, &v.PacketsAB, &v.PacketsBA, &v.BytesAB, &v.BytesBA, &v.State, &first, &last, &v.PCAPFile); err != nil {
			return nil, err
		}
		v.FirstSeen, v.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		items = append(items, v)
	}
	return items, rows.Err()
}

const networkHistoryLimit = 5000

// PruneNetworkHistory keeps the searchable network summaries bounded while
// leaving the original PCAPNG captures untouched.
func (idx *IndexDB) PruneNetworkHistory() error {
	if idx == nil || idx.db == nil {
		return nil
	}
	now := time.Now()
	idx.mu.Lock()
	if !idx.lastNetworkPrune.IsZero() && now.Sub(idx.lastNetworkPrune) < 10*time.Minute {
		idx.mu.Unlock()
		return nil
	}
	idx.lastNetworkPrune = now
	idx.mu.Unlock()

	statements := []string{
		`DELETE FROM devices WHERE mac NOT IN (SELECT mac FROM devices ORDER BY last_seen DESC LIMIT ?)`,
		`DELETE FROM dhcp_leases WHERE rowid NOT IN (SELECT rowid FROM dhcp_leases ORDER BY last_seen DESC LIMIT ?)`,
		`DELETE FROM dns_queries WHERE id NOT IN (SELECT id FROM dns_queries ORDER BY first_seen DESC LIMIT ?)`,
		`DELETE FROM arp_entries WHERE rowid NOT IN (SELECT rowid FROM arp_entries ORDER BY last_seen DESC LIMIT ?)`,
		`DELETE FROM ipv6_observations WHERE rowid NOT IN (SELECT rowid FROM ipv6_observations ORDER BY last_seen DESC LIMIT ?)`,
		`DELETE FROM conversations WHERE rowid NOT IN (SELECT rowid FROM conversations ORDER BY last_seen DESC LIMIT ?)`,
		`DELETE FROM network_gps_observations WHERE id NOT IN (SELECT id FROM network_gps_observations ORDER BY observed_at DESC, id DESC LIMIT ?)`,
	}
	for _, statement := range statements {
		if _, err := idx.db.Exec(statement, networkHistoryLimit); err != nil {
			idx.mu.Lock()
			idx.lastNetworkPrune = time.Time{}
			idx.mu.Unlock()
			return fmt.Errorf("prune network history: %w", err)
		}
	}
	return nil
}

func clampLimit(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	if value > 500 {
		return 500
	}
	return value
}

func parseMACKey(value string) [6]byte {
	var out [6]byte
	parts := [6]byte{}
	var a, b byte
	if len(value) != 17 {
		return out
	}
	for i := 0; i < 6; i++ {
		a, b = hexByte(value[i*3]), hexByte(value[i*3+1])
		if a == 0xff || b == 0xff || (i < 5 && value[i*3+2] != ':') {
			return [6]byte{}
		}
		parts[i] = a<<4 | b
	}
	return parts
}

func hexByte(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0xff
	}
}

func recordUnixNano(value time.Time) int64 {
	if value.IsZero() {
		return time.Now().UnixNano()
	}
	return value.UnixNano()
}

func recordUnixTime(value time.Time) int64 {
	if value.IsZero() {
		return time.Now().Unix()
	}
	return value.Unix()
}
