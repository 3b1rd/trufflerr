package app

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func pkt(at time.Time, proto, src, dst string, length int) PacketInfo {
	return PacketInfo{At: at, Length: length, Protocol: proto, Frame: "ETHERNET", SourceIP: src, DestIP: dst}
}

func TestAnalyzerAggregates(t *testing.T) {
	a := newTrafficAnalyzer()
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a.Add(pkt(t0, "TCP", "10.0.0.1", "10.0.0.2", 1000))
	a.Add(pkt(t0.Add(500*time.Millisecond), "TCP", "10.0.0.2", "10.0.0.1", 200))
	a.Add(pkt(t0.Add(2*time.Second), "DNS", "10.0.0.1", "10.0.0.53", 80))
	a.Add(pkt(t0.Add(10*time.Second), "ARP", "", "", 60))

	r := a.Report()
	if r.Packets != 4 || r.Bytes != 1340 {
		t.Fatalf("totals = %d/%d", r.Packets, r.Bytes)
	}
	if r.DurationSec != 10 || r.AvgPPS != 0.4 {
		t.Errorf("duration %.1f avg pps %.2f", r.DurationSec, r.AvgPPS)
	}
	if r.PeakPPS != 2 {
		t.Errorf("peak pps = %d, want 2 (two packets in the first second)", r.PeakPPS)
	}
	if r.Protocols[0].Name != "TCP" || r.Protocols[0].Packets != 2 || r.Protocols[0].Bytes != 1200 {
		t.Errorf("protocols: %+v", r.Protocols)
	}
	top := r.Talkers[0]
	if top.Endpoint != "10.0.0.1" || top.TxBytes != 1080 || top.RxBytes != 200 {
		t.Errorf("top talker: %+v", top)
	}
	// A->B and B->A share one conversation row.
	if len(r.Conversations) < 1 || r.Conversations[0].Packets != 2 || r.Conversations[0].Bytes != 1200 {
		t.Errorf("conversations: %+v", r.Conversations)
	}
	if r.UniqueIPs != 2 {
		t.Errorf("unique source IPs = %d, want 2", r.UniqueIPs)
	}
	if r.Truncated {
		t.Error("small capture must not report truncation")
	}
}

func TestAnalyzerBroadcastIsNotACounterparty(t *testing.T) {
	a := newTrafficAnalyzer()
	a.Add(PacketInfo{Length: 60, Protocol: "ARP", SourceMAC: "00:11:22:33:44:55", DestMAC: "ff:ff:ff:ff:ff:ff"})
	a.Add(PacketInfo{Length: 60, Protocol: "UDP", SourceIP: "10.0.0.1", DestIP: "224.0.0.251"})
	r := a.Report()
	if len(r.Conversations) != 0 {
		t.Errorf("group-addressed traffic created conversations: %+v", r.Conversations)
	}
	for _, tk := range r.Talkers {
		if tk.Endpoint == "ff:ff:ff:ff:ff:ff" || tk.Endpoint == "224.0.0.251" {
			t.Errorf("group address ranked as talker: %+v", tk)
		}
	}
}

func TestIsGroupAddress(t *testing.T) {
	yes := []string{"ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "33:33:00:00:00:01", "224.0.0.1", "239.255.255.250",
		"255.255.255.255", "ff02::1", "ff02:0:0:0:0:0:0:fb"}
	no := []string{"", "-", "00:11:22:33:44:55", "10.0.0.1", "192.168.1.255", "223.1.1.1", "240.0.0.1", "fe80::1", "2001:db8::1", "ffoo"}
	for _, s := range yes {
		if !isGroupAddress(s) {
			t.Errorf("%q should be a group address", s)
		}
	}
	for _, s := range no {
		if isGroupAddress(s) {
			t.Errorf("%q should not be a group address", s)
		}
	}
}

func TestBoundedTableNeverExceedsLimitAndKeepsHeavyHitters(t *testing.T) {
	tbl := newBoundedTable[string](64)
	for i := 0; i < 10; i++ { // a genuine heavy hitter
		tbl.addTx("heavy", 1500)
	}
	for i := 0; i < 5000; i++ { // flood of one-off keys (randomized MACs)
		tbl.addTx(fmt.Sprintf("noise-%d", i), 60)
		if tbl.len() > 64 {
			t.Fatalf("table grew to %d", tbl.len())
		}
		tbl.addTx("heavy", 1500) // keep it hot, as real heavy hitters are
	}
	top := tbl.top(1, lessString)
	if len(top) != 1 || top[0].Key != "heavy" {
		t.Fatalf("heavy hitter lost: %+v", top)
	}
	if tbl.evicted == 0 {
		t.Fatal("expected evictions")
	}
}

func TestAnalyzerMemoryIsBoundedUnderMACFlood(t *testing.T) {
	a := newTrafficAnalyzer()
	for i := 0; i < 20000; i++ {
		mac := fmt.Sprintf("02:00:%02x:%02x:%02x:01", i>>16&0xff, i>>8&0xff, i&0xff)
		a.Add(PacketInfo{Length: 60, Protocol: "DATA", SourceMAC: mac, DestMAC: "00:11:22:33:44:55"})
	}
	r := a.Report()
	if !r.Truncated {
		t.Error("report must flag truncation after a flood")
	}
	if a.talkers.len() > analysisTableLimit || len(a.macs) > analysisMACSetLimit {
		t.Errorf("unbounded growth: talkers=%d macs=%d", a.talkers.len(), len(a.macs))
	}
}

func TestAnalyzerRadioTCPAndDNS(t *testing.T) {
	a := newTrafficAnalyzer()
	a.Add(PacketInfo{Length: 100, Channel: 6, HasRSSI: true, RSSI: -40, Protocol: "MGMT", Frame: "MGMT BEACON"})
	a.Add(PacketInfo{Length: 100, Channel: 6, HasRSSI: true, RSSI: -80, Protocol: "MGMT", Frame: "MGMT BEACON"})
	a.Add(PacketInfo{Length: 100, Channel: 11, HasRSSI: true, RSSI: 0, Protocol: "DATA", Frame: "DATA"})
	a.Add(PacketInfo{Length: 70, Protocol: "TCP", TransportProtocol: "TCP", TCPFlags: tcpSYN})
	a.Add(PacketInfo{Length: 70, Protocol: "TCP", TransportProtocol: "TCP", TCPFlags: tcpSYN | tcpACK})
	a.Add(PacketInfo{Length: 70, Protocol: "TCP", TransportProtocol: "TCP", TCPFlags: tcpRST | tcpACK})
	a.Add(PacketInfo{Length: 70, Protocol: "TCP", TransportProtocol: "TCP", TCPFlags: tcpFIN | tcpACK})
	a.Add(PacketInfo{Length: 80, Protocol: "DNS", DNSDomain: "Example.COM", SourceIP: "10.0.0.1", DestIP: "10.0.0.53"})
	a.Add(PacketInfo{Length: 90, Protocol: "DNS", DNSDomain: "example.com", DNSIsResponse: true})

	r := a.Report()
	if r.RSSI == nil || r.RSSI.Min != -80 || r.RSSI.Max != -40 || r.RSSI.Avg != -60 || r.RSSI.Samples != 2 {
		t.Errorf("rssi: %+v (RSSI 0 means unknown and must be excluded)", r.RSSI)
	}
	if r.Channels[0].Channel != 6 || r.Channels[0].Packets != 2 {
		t.Errorf("channels: %+v", r.Channels)
	}
	if r.TCP != (TCPStat{SYN: 1, SYNACK: 1, RST: 1, FIN: 1}) {
		t.Errorf("tcp: %+v", r.TCP)
	}
	if r.DNSQueries != 1 || r.DNSResponses != 1 || len(r.Domains) != 1 || r.Domains[0].Name != "example.com" {
		t.Errorf("dns: %+v", r)
	}
}

func TestSizeBuckets(t *testing.T) {
	cases := map[int]int{0: 0, 64: 0, 65: 1, 128: 1, 1518: 5, 1519: 6, 65535: 6}
	for n, want := range cases {
		if got := sizeBucket(n); got != want {
			t.Errorf("sizeBucket(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestReportSerializesToJSON(t *testing.T) {
	a := newTrafficAnalyzer()
	a.Add(pkt(time.Now(), "TCP", "10.0.0.1", "10.0.0.2", 100))
	b, err := json.Marshal(a.Report())
	if err != nil {
		t.Fatal(err)
	}
	var back TrafficReport
	if err := json.Unmarshal(b, &back); err != nil || back.Packets != 1 {
		t.Fatalf("round trip failed: %v %+v", err, back)
	}
}

func TestAnalyzerReset(t *testing.T) {
	a := newTrafficAnalyzer()
	a.Add(pkt(time.Now(), "TCP", "1.1.1.1", "2.2.2.2", 10))
	a.reset()
	if r := a.Report(); r.Packets != 0 || len(r.Talkers) != 0 || r.PeakPPS != 0 {
		t.Fatalf("reset left state behind: %+v", r)
	}
}

func TestLiveSessionIsConcurrencySafe(t *testing.T) {
	s := &liveSessionStats{a: newTrafficAnalyzer(), started: time.Now()}
	done := make(chan struct{})
	for g := 0; g < 4; g++ {
		go func() {
			for i := 0; i < 500; i++ {
				s.add(pkt(time.Now(), "TCP", "1.1.1.1", "2.2.2.2", 10))
				s.report()
			}
			done <- struct{}{}
		}()
	}
	for g := 0; g < 4; g++ {
		<-done
	}
	if r, _ := s.report(); r.Packets != 2000 {
		t.Fatalf("packets = %d, want 2000", r.Packets)
	}
}

func BenchmarkAnalyzerAdd(b *testing.B) {
	a := newTrafficAnalyzer()
	p := PacketInfo{At: time.Now(), Length: 512, Protocol: "TCP", Frame: "ETHERNET", TransportProtocol: "TCP",
		SourceIP: "10.0.0.1", DestIP: "10.0.0.2", SourceMAC: "00:11:22:33:44:55", DestMAC: "00:11:22:33:44:66"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		a.Add(p)
	}
}
