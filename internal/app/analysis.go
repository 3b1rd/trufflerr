package app

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// This file is the analysis engine. It turns a stream of decoded PacketInfo
// records into a TrafficReport: protocol mix, top talkers, conversations,
// queried names, size/RSSI/channel distributions and rates.
//
// Design rules:
//
//   - No package-level state. The same engine serves the live session
//     (liveSession, below) and offline PCAPNG analysis (capture_report.go).
//   - Bounded memory. Every table that can grow with attacker-controlled
//     cardinality (MACs, IPs, domains...) is a boundedTable that sheds its
//     least significant half when full, so a flood of randomized MAC
//     addresses cannot exhaust the RAM of a small ARM board.
//   - Cheap on the hot path. Map keys are strings already owned by the
//     PacketInfo, and composite keys are comparable structs, so Add does not
//     allocate in the steady state.

const (
	analysisTableLimit  = 512  // entries kept per cardinality-bound table
	analysisReportTopN  = 10   // rows per ranking in a report
	analysisMACSetLimit = 4096 // distinct MAC/IP addresses tracked for uniqueness
)

// sizeBucketBounds are the inclusive upper bounds of the frame-size histogram;
// frames larger than the last bound fall in the final bucket.
var sizeBucketBounds = [...]int{64, 128, 256, 512, 1024, 1518}

// SizeBucketLabels names each histogram bucket in report order.
var sizeBucketLabels = [len(sizeBucketBounds) + 1]string{"<=64", "65-128", "129-256", "257-512", "513-1024", "1025-1518", ">1518"}

// tableEntry is one ranked row. Tx counts traffic sent by the key and Rx
// traffic addressed to it; tables that do not distinguish direction use Tx.
type tableEntry[K comparable] struct {
	Key       K
	TxPackets uint64
	TxBytes   uint64
	RxPackets uint64
	RxBytes   uint64
}

func (e tableEntry[K]) packets() uint64 { return e.TxPackets + e.RxPackets }
func (e tableEntry[K]) bytes() uint64   { return e.TxBytes + e.RxBytes }

// boundedTable is a counter table with a hard size limit.
//
// When an insert would exceed the limit, the table drops the half of its
// entries with the fewest bytes (ties broken by packets). Eviction is O(n log n)
// but happens at most once per n/2 inserts, so the amortized cost per packet
// is O(log n). Counts of surviving heavy hitters are exact from the moment
// they entered the table; the Evicted counter tells a report reader that the
// long tail was truncated.
type boundedTable[K comparable] struct {
	limit   int
	rows    map[K]*tableEntry[K]
	evicted uint64
}

func newBoundedTable[K comparable](limit int) *boundedTable[K] {
	if limit < 4 {
		limit = 4
	}
	return &boundedTable[K]{limit: limit, rows: make(map[K]*tableEntry[K])}
}

func (t *boundedTable[K]) row(key K) *tableEntry[K] {
	if e, ok := t.rows[key]; ok {
		return e
	}
	if len(t.rows) >= t.limit {
		t.evictHalf()
	}
	e := &tableEntry[K]{Key: key}
	t.rows[key] = e
	return e
}

func (t *boundedTable[K]) addTx(key K, bytes int) {
	e := t.row(key)
	e.TxPackets++
	e.TxBytes += uint64(bytes)
}

func (t *boundedTable[K]) addRx(key K, bytes int) {
	e := t.row(key)
	e.RxPackets++
	e.RxBytes += uint64(bytes)
}

func (t *boundedTable[K]) evictHalf() {
	all := make([]*tableEntry[K], 0, len(t.rows))
	for _, e := range t.rows {
		all = append(all, e)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].bytes() != all[j].bytes() {
			return all[i].bytes() < all[j].bytes()
		}
		return all[i].packets() < all[j].packets()
	})
	drop := len(all) / 2
	if drop == 0 {
		drop = 1
	}
	for _, e := range all[:drop] {
		delete(t.rows, e.Key)
	}
	t.evicted += uint64(drop)
}

// top returns up to n rows ordered by bytes (then packets) descending. The
// secondary key makes ordering deterministic for equal counts via less.
func (t *boundedTable[K]) top(n int, less func(a, b K) bool) []tableEntry[K] {
	rows := make([]tableEntry[K], 0, len(t.rows))
	for _, e := range t.rows {
		rows = append(rows, *e)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].bytes() != rows[j].bytes() {
			return rows[i].bytes() > rows[j].bytes()
		}
		if rows[i].packets() != rows[j].packets() {
			return rows[i].packets() > rows[j].packets()
		}
		return less(rows[i].Key, rows[j].Key)
	})
	if n > 0 && len(rows) > n {
		rows = rows[:n]
	}
	return rows
}

func (t *boundedTable[K]) len() int { return len(t.rows) }

func lessString(a, b string) bool { return a < b }

// pairKey identifies a bidirectional conversation. Endpoints are stored in
// canonical (sorted) order so A->B and B->A share one row.
type pairKey struct {
	A, B  string
	Proto string
}

func canonicalPair(a, b, proto string) pairKey {
	if b < a {
		a, b = b, a
	}
	return pairKey{A: a, B: b, Proto: proto}
}

func lessPair(x, y pairKey) bool {
	if x.A != y.A {
		return x.A < y.A
	}
	if x.B != y.B {
		return x.B < y.B
	}
	return x.Proto < y.Proto
}

// trafficAnalyzer is not safe for concurrent use; liveSession wraps it with
// a mutex and offline analysis owns its instance outright.
type trafficAnalyzer struct {
	packets, bytes uint64
	first, last    time.Time

	protocols *boundedTable[string]
	frames    *boundedTable[string]
	channels  map[int]uint64
	talkers   *boundedTable[string]
	pairs     *boundedTable[pairKey]
	domains   *boundedTable[string]
	macs      map[string]struct{}
	ips       map[string]struct{}
	addrFull  bool
	vlans     map[uint16]uint64

	sizes [len(sizeBucketLabels)]uint64

	rssiMin, rssiMax int8
	rssiSum          int64
	rssiN            uint64

	tcpSyn, tcpSynAck, tcpRst, tcpFin uint64

	secStart               int64 // unix second of the bucket being filled
	secCount               uint64
	peakPPS                uint64
	peakAt                 time.Time
	dnsQueries, dnsReplies uint64
	malformedOrShort       uint64
}

func newTrafficAnalyzer() *trafficAnalyzer {
	a := &trafficAnalyzer{}
	a.reset()
	return a
}

func (a *trafficAnalyzer) reset() {
	*a = trafficAnalyzer{
		protocols: newBoundedTable[string](analysisTableLimit),
		frames:    newBoundedTable[string](analysisTableLimit),
		channels:  make(map[int]uint64),
		talkers:   newBoundedTable[string](analysisTableLimit),
		pairs:     newBoundedTable[pairKey](analysisTableLimit),
		domains:   newBoundedTable[string](analysisTableLimit),
		macs:      make(map[string]struct{}),
		ips:       make(map[string]struct{}),
		vlans:     make(map[uint16]uint64),
	}
}

// Add folds one decoded packet into the aggregate.
func (a *trafficAnalyzer) Add(p PacketInfo) {
	a.packets++
	a.bytes += uint64(p.Length)
	if !p.At.IsZero() {
		if a.first.IsZero() || p.At.Before(a.first) {
			a.first = p.At
		}
		if p.At.After(a.last) {
			a.last = p.At
		}
		a.countSecond(p.At)
	}

	a.protocols.addTx(fallback(p.Protocol, "OTHER"), p.Length)
	a.frames.addTx(fallback(p.Frame, "UNKNOWN"), p.Length)
	a.sizes[sizeBucket(p.Length)]++
	if p.Channel > 0 {
		a.channels[p.Channel]++
	}
	if p.HasVLAN {
		a.vlans[p.VLANID]++
	}
	if p.HasRSSI && p.RSSI != 0 {
		if a.rssiN == 0 || p.RSSI < a.rssiMin {
			a.rssiMin = p.RSSI
		}
		if a.rssiN == 0 || p.RSSI > a.rssiMax {
			a.rssiMax = p.RSSI
		}
		a.rssiSum += int64(p.RSSI)
		a.rssiN++
	}

	src := packetEndpoint(p.SourceIP, p.SourceMAC)
	dst := packetEndpoint(p.DestIP, p.DestMAC)
	if src != "-" {
		a.talkers.addTx(src, p.Length)
	}
	if dst != "-" && !isGroupAddress(dst) {
		a.talkers.addRx(dst, p.Length)
	}
	if src != "-" && dst != "-" && !isGroupAddress(dst) {
		proto := p.TransportProtocol
		if proto == "" {
			proto = p.Protocol
		}
		a.pairs.addTx(canonicalPair(src, dst, proto), p.Length)
	}

	a.noteAddress(p.SourceMAC, a.macs)
	a.noteAddress(p.SourceIP, a.ips)

	if p.DNSDomain != "" {
		if p.DNSIsResponse {
			a.dnsReplies++
		} else {
			a.dnsQueries++
			a.domains.addTx(strings.ToLower(p.DNSDomain), p.Length)
		}
	}
	if p.TransportProtocol == "TCP" {
		a.countTCP(p.TCPFlags)
	}
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

func (a *trafficAnalyzer) countTCP(flags uint8) {
	switch {
	case flags&tcpSYN != 0 && flags&tcpACK != 0:
		a.tcpSynAck++
	case flags&tcpSYN != 0:
		a.tcpSyn++
	}
	if flags&tcpRST != 0 {
		a.tcpRst++
	}
	if flags&tcpFIN != 0 {
		a.tcpFin++
	}
}

func (a *trafficAnalyzer) noteAddress(addr string, set map[string]struct{}) {
	if addr == "" {
		return
	}
	if _, ok := set[addr]; ok {
		return
	}
	if len(set) >= analysisMACSetLimit {
		a.addrFull = true
		return
	}
	set[addr] = struct{}{}
}

// countSecond maintains the busiest-second statistic without storing a
// per-second series.
func (a *trafficAnalyzer) countSecond(at time.Time) {
	sec := at.Unix()
	if sec != a.secStart {
		a.closeSecond()
		a.secStart = sec
		a.secCount = 0
	}
	a.secCount++
	if a.secCount > a.peakPPS {
		a.peakPPS = a.secCount
		a.peakAt = at
	}
}

func (a *trafficAnalyzer) closeSecond() {
	if a.secCount > a.peakPPS {
		a.peakPPS = a.secCount
	}
}

func sizeBucket(n int) int {
	for i, bound := range sizeBucketBounds {
		if n <= bound {
			return i
		}
	}
	return len(sizeBucketBounds)
}

// isGroupAddress reports whether an endpoint string is a broadcast or
// multicast address. It works on the string form used by PacketInfo and
// deliberately avoids net.ParseIP, which would allocate on every packet.
func isGroupAddress(s string) bool {
	switch {
	case s == "" || s == "-":
		return false
	case strings.HasPrefix(s, "ff") && strings.Count(s, ":") >= 2:
		// ff:ff:... MAC broadcast, or an ff00::/8 IPv6 multicast address.
		return true
	case s == "255.255.255.255":
		return true
	}
	if i := strings.IndexByte(s, '.'); i > 0 && i <= 3 { // IPv4 dotted quad
		first := 0
		for _, c := range s[:i] {
			if c < '0' || c > '9' {
				return false
			}
			first = first*10 + int(c-'0')
		}
		return first >= 224 && first <= 239
	}
	if len(s) == 17 && s[2] == ':' { // MAC: low bit of the first octet = group
		hi, ok1 := hexNibble(s[0])
		lo, ok2 := hexNibble(s[1])
		return ok1 && ok2 && (hi<<4|lo)&0x01 != 0
	}
	return false
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// ---------------------------------------------------------------- reports

// NamedStat is a labelled packet/byte total.
type NamedStat struct {
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// EndpointStat is one ranked talker.
type EndpointStat struct {
	Endpoint  string `json:"endpoint"`
	TxPackets uint64 `json:"tx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
}

// PairStat is one ranked conversation.
type PairStat struct {
	A       string `json:"a"`
	B       string `json:"b"`
	Proto   string `json:"protocol"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ChannelStat is the packet count seen on one radio channel.
type ChannelStat struct {
	Channel int    `json:"channel"`
	Packets uint64 `json:"packets"`
}

// SizeStat is one frame-size histogram bucket.
type SizeStat struct {
	Range   string `json:"range"`
	Packets uint64 `json:"packets"`
}

// RSSIStat summarizes signal strength over all frames that carried it.
type RSSIStat struct {
	Samples uint64  `json:"samples"`
	Min     int     `json:"min_dbm"`
	Max     int     `json:"max_dbm"`
	Avg     float64 `json:"avg_dbm"`
}

// TCPStat counts connection-level flag events (frames, not connections).
type TCPStat struct {
	SYN    uint64 `json:"syn"`
	SYNACK uint64 `json:"syn_ack"`
	RST    uint64 `json:"rst"`
	FIN    uint64 `json:"fin"`
}

// TrafficReport is an immutable snapshot of an analyzer.
type TrafficReport struct {
	Packets       uint64         `json:"packets"`
	Bytes         uint64         `json:"bytes"`
	First         time.Time      `json:"first,omitempty"`
	Last          time.Time      `json:"last,omitempty"`
	DurationSec   float64        `json:"duration_seconds"`
	AvgPPS        float64        `json:"avg_packets_per_second"`
	AvgBitsPerSec float64        `json:"avg_bits_per_second"`
	PeakPPS       uint64         `json:"peak_packets_per_second"`
	PeakAt        time.Time      `json:"peak_at,omitempty"`
	Protocols     []NamedStat    `json:"protocols"`
	Frames        []NamedStat    `json:"frame_types"`
	Channels      []ChannelStat  `json:"channels,omitempty"`
	Sizes         []SizeStat     `json:"frame_sizes"`
	RSSI          *RSSIStat      `json:"rssi,omitempty"`
	TCP           TCPStat        `json:"tcp"`
	Talkers       []EndpointStat `json:"top_talkers"`
	Conversations []PairStat     `json:"top_conversations"`
	Domains       []NamedStat    `json:"top_dns_queries"`
	DNSQueries    uint64         `json:"dns_queries"`
	DNSResponses  uint64         `json:"dns_responses"`
	UniqueMACs    int            `json:"unique_source_macs"`
	UniqueIPs     int            `json:"unique_source_ips"`
	VLANs         []uint16       `json:"vlans,omitempty"`
	// Truncated is true when a table or address set reached its memory
	// bound; rankings are still correct for heavy hitters but counts of
	// unique addresses are lower bounds.
	Truncated bool `json:"truncated"`
}

// Report snapshots the analyzer. It is safe to keep and serialize.
func (a *trafficAnalyzer) Report() TrafficReport {
	a.closeSecond()
	r := TrafficReport{
		Packets: a.packets, Bytes: a.bytes, First: a.first, Last: a.last,
		PeakPPS: a.peakPPS, PeakAt: a.peakAt,
		TCP:        TCPStat{SYN: a.tcpSyn, SYNACK: a.tcpSynAck, RST: a.tcpRst, FIN: a.tcpFin},
		DNSQueries: a.dnsQueries, DNSResponses: a.dnsReplies,
		UniqueMACs: len(a.macs), UniqueIPs: len(a.ips),
		Truncated: a.addrFull || a.protocols.evicted+a.frames.evicted+a.talkers.evicted+a.pairs.evicted+a.domains.evicted > 0,
	}
	if !a.first.IsZero() && a.last.After(a.first) {
		d := a.last.Sub(a.first).Seconds()
		r.DurationSec = d
		r.AvgPPS = float64(a.packets) / d
		r.AvgBitsPerSec = float64(a.bytes) * 8 / d
	}
	r.Protocols = namedRows(a.protocols, 0)
	r.Frames = namedRows(a.frames, 0)
	r.Domains = namedRows(a.domains, analysisReportTopN)
	for _, e := range a.talkers.top(analysisReportTopN, lessString) {
		r.Talkers = append(r.Talkers, EndpointStat{e.Key, e.TxPackets, e.TxBytes, e.RxPackets, e.RxBytes})
	}
	for _, e := range a.pairs.top(analysisReportTopN, lessPair) {
		r.Conversations = append(r.Conversations, PairStat{e.Key.A, e.Key.B, e.Key.Proto, e.packets(), e.bytes()})
	}
	for ch, n := range a.channels {
		r.Channels = append(r.Channels, ChannelStat{ch, n})
	}
	sort.Slice(r.Channels, func(i, j int) bool {
		if r.Channels[i].Packets != r.Channels[j].Packets {
			return r.Channels[i].Packets > r.Channels[j].Packets
		}
		return r.Channels[i].Channel < r.Channels[j].Channel
	})
	for i, label := range sizeBucketLabels {
		r.Sizes = append(r.Sizes, SizeStat{label, a.sizes[i]})
	}
	if a.rssiN > 0 {
		r.RSSI = &RSSIStat{
			Samples: a.rssiN, Min: int(a.rssiMin), Max: int(a.rssiMax),
			Avg: float64(a.rssiSum) / float64(a.rssiN),
		}
	}
	for id := range a.vlans {
		r.VLANs = append(r.VLANs, id)
	}
	sort.Slice(r.VLANs, func(i, j int) bool { return r.VLANs[i] < r.VLANs[j] })
	return r
}

func namedRows(t *boundedTable[string], n int) []NamedStat {
	rows := t.top(n, lessString)
	out := make([]NamedStat, len(rows))
	for i, e := range rows {
		out[i] = NamedStat{Name: e.Key, Packets: e.packets(), Bytes: e.bytes()}
	}
	// Protocol/frame rankings read best by packet count.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Packets > out[j].Packets })
	return out
}

// ------------------------------------------------------------ live session

// liveSession is the process-wide analyzer behind the "Session" views. It
// aggregates everything the receiver decodes, whether or not a PCAPNG file is
// being written, and is never persisted.
type liveSessionStats struct {
	mu      sync.Mutex
	a       *trafficAnalyzer
	started time.Time
}

var liveSession = &liveSessionStats{a: newTrafficAnalyzer(), started: time.Now()}

func (s *liveSessionStats) add(p PacketInfo) {
	s.mu.Lock()
	s.a.Add(p)
	s.mu.Unlock()
}

func (s *liveSessionStats) report() (TrafficReport, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.a.Report(), s.started
}

func (s *liveSessionStats) reset() {
	s.mu.Lock()
	s.a.reset()
	s.started = time.Now()
	s.mu.Unlock()
}
