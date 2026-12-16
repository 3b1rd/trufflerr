package app

import (
	"testing"
	"time"
)

var (
	testBSSID = [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	testSTA   = [6]byte{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
)

func TestClassifySecurity(t *testing.T) {
	tests := []struct {
		name string
		caps uint16
		rsn  []byte
		wpa1 bool
		want string
		pmf  string
	}{
		{"open", 0, nil, false, "OPEN", ""},
		{"wep", capabilityPrivacy, nil, false, "WEP", ""},
		{"wpa1", capabilityPrivacy, nil, true, "WPA", ""},
		{"wpa2 psk", capabilityPrivacy, testRSN([]byte{2}, 0)[2:], false, "WPA2-PSK", ""},
		{"wpa2 enterprise", capabilityPrivacy, testRSN([]byte{1}, 0)[2:], false, "WPA2-EAP", ""},
		{"wpa3", capabilityPrivacy, testRSN([]byte{8}, rsnCapMFPRequired|rsnCapMFPCapable)[2:], false, "WPA3-SAE", "required"},
		{"transition", capabilityPrivacy, testRSN([]byte{2, 8}, rsnCapMFPCapable)[2:], false, "WPA2/WPA3", "capable"},
		{"owe", 0, testRSN([]byte{18}, 0)[2:], false, "OWE", ""},
		{"suite b", capabilityPrivacy, testRSN([]byte{12}, 0)[2:], false, "WPA3-EAP-192", ""},
		{"wpa+wpa2", capabilityPrivacy, testRSN([]byte{2}, 0)[2:], true, "WPA/WPA2-PSK", ""},
		{"garbage rsn", capabilityPrivacy, []byte{9, 9, 9}, false, "WPA2", ""},
	}
	for _, tt := range tests {
		got, pmf := classifySecurity(tt.caps, tt.rsn, tt.wpa1)
		if got != tt.want || pmf != tt.pmf {
			t.Errorf("%s: got %q/%q, want %q/%q", tt.name, got, pmf, tt.want, tt.pmf)
		}
	}
}

func TestParseRSNRejectsTruncation(t *testing.T) {
	full := testRSN([]byte{2, 8}, 0)[2:]
	for n := 0; n < len(full)-2; n++ { // every proper prefix must not panic
		parseRSN(full[:n])
	}
	if _, _, ok := parseRSN(full[:10]); ok {
		t.Fatal("truncated RSN element must not parse")
	}
	huge := append([]byte{1, 0, 0, 0xf, 0xac, 4, 0xff, 0xff}, 0, 0)
	if _, _, ok := parseRSN(huge); ok {
		t.Fatal("pairwise count beyond the buffer must be rejected")
	}
}

func TestParseBeaconIEs(t *testing.T) {
	info := parseBeaconIEs(capabilityPrivacy,
		append(append(testIE(0, []byte("Home\x01Net")...), testIE(3, 6)...), testRSN([]byte{2}, 0)...))
	if info.SSID != "Home?Net" {
		t.Errorf("SSID = %q, control characters must be replaced", info.SSID)
	}
	if info.Channel != 6 || info.Security != "WPA2-PSK" || info.Hidden {
		t.Errorf("unexpected info: %+v", info)
	}

	hidden := parseBeaconIEs(0, testIE(0, 0, 0, 0))
	if !hidden.Hidden || hidden.SSID != "<hidden>" {
		t.Errorf("NUL-filled SSID should be hidden: %+v", hidden)
	}
	if got := parseBeaconIEs(0, nil); got.SSID != "<no-ssid-tag>" {
		t.Errorf("missing SSID element: %q", got.SSID)
	}
	// 5 GHz APs carry the channel in HT Operation instead of DS Parameter Set.
	if got := parseBeaconIEs(0, testIE(61, 36, 0, 0)); got.Channel != 36 {
		t.Errorf("HT operation channel = %d, want 36", got.Channel)
	}
	// A length that overruns the buffer must stop parsing, not panic.
	parseBeaconIEs(0, []byte{0, 200, 'x'})
}

func TestLongSSIDIsClipped(t *testing.T) {
	long := make([]byte, 64)
	for i := range long {
		long[i] = 'a'
	}
	if s, _ := cleanSSID(long); len(s) != ssidMaxBytes {
		t.Errorf("SSID length = %d, want %d", len(s), ssidMaxBytes)
	}
}

func TestChannelAndBandMapping(t *testing.T) {
	cases := []struct {
		mhz, ch int
		band    string
	}{{2412, 1, "2.4G"}, {2437, 6, "2.4G"}, {2472, 13, "2.4G"}, {2484, 14, "2.4G"},
		{5180, 36, "5G"}, {5745, 149, "5G"}, {5955, 1, "6G"}, {1234, 0, ""}}
	for _, c := range cases {
		if got := channelFromFrequency(c.mhz); got != c.ch {
			t.Errorf("channel(%d) = %d, want %d", c.mhz, got, c.ch)
		}
		if got := bandForFrequency(c.mhz); got != c.band {
			t.Errorf("band(%d) = %q, want %q", c.mhz, got, c.band)
		}
	}
}

func TestRadiotapFrequencyAndRSSI(t *testing.T) {
	rt := testRadiotap(5180, -61)
	if f, ok := extractRadiotapFrequency(rt); !ok || f != 5180 {
		t.Fatalf("frequency = %d,%v", f, ok)
	}
	if r, ok := extractRSSI(rt); !ok || r != -61 {
		t.Fatalf("rssi = %d,%v", r, ok)
	}
	if _, ok := extractRadiotapFrequency(rt[:9]); ok {
		t.Fatal("truncated header must not yield a frequency")
	}
}

func TestInventoryTracksAccessPointsAndStations(t *testing.T) {
	inv := newAPInventory()
	inv.lookup = func([6]byte) (string, bool) { return "TestVendor", true }
	now := time.Now()
	beacon := testBeacon(testBSSID, capabilityPrivacy, testIE(0, []byte("Lab")...), testRSN([]byte{2}, 0))

	inv.ObserveBeacon(beacon, -70, 2437, 0, now)
	inv.ObserveBeacon(beacon, -55, 2437, 0, now.Add(time.Second))
	inv.ObserveStation(testDataToAP(testBSSID, testSTA))
	inv.ObserveStation(testDataToAP(testBSSID, testSTA)) // same station: no double count
	inv.ObserveStation(testDataToAP([6]byte{9, 9, 9, 9, 9, 9}, testSTA))

	aps := inv.Snapshot(APSortSignal)
	if len(aps) != 1 {
		t.Fatalf("APs = %d, want 1 (stations of unknown APs are ignored)", len(aps))
	}
	ap := aps[0]
	if ap.SSID != "Lab" || ap.Channel != 6 || ap.Band != "2.4G" || ap.Security != "WPA2-PSK" ||
		ap.Vendor != "TestVendor" || ap.Beacons != 2 || ap.RSSI != -55 || ap.BestRSSI != -55 || ap.Clients != 1 {
		t.Fatalf("unexpected record: %+v", ap)
	}
	if !ap.LastSeen.After(ap.FirstSeen) {
		t.Error("LastSeen should advance")
	}
}

func TestInventoryKeepsLearnedSSIDWhenBeaconTurnsHidden(t *testing.T) {
	inv := newAPInventory()
	inv.lookup = nil
	now := time.Now()
	inv.ObserveBeacon(testBeacon(testBSSID, 0, testIE(0, []byte("Cafe")...)), -60, 0, 1, now)
	inv.ObserveBeacon(testBeacon(testBSSID, 0, testIE(0)), -60, 0, 1, now)
	if got := inv.Snapshot(APSortName)[0].SSID; got != "Cafe" {
		t.Fatalf("SSID = %q, want the learned name to survive", got)
	}
}

func TestInventoryIgnoresMalformedAndGroupStations(t *testing.T) {
	inv := newAPInventory()
	inv.ObserveBeacon([]byte{0x80, 0}, 0, 0, 0, time.Now()) // far too short
	inv.ObserveBeacon(testBeacon(testBSSID, 0, testIE(0, 'x')), -50, 0, 0, time.Now())
	inv.ObserveStation(testDataToAP(testBSSID, [6]byte{0x01, 0, 0x5e, 0, 0, 1})) // multicast "station"
	inv.ObserveStation(make([]byte, 10))
	if aps := inv.Snapshot(APSortSignal); len(aps) != 1 || aps[0].Clients != 0 {
		t.Fatalf("unexpected inventory: %+v", aps)
	}
}

func TestInventoryIsBounded(t *testing.T) {
	inv := newAPInventory()
	base := time.Now()
	for i := 0; i < apInventoryLimit+40; i++ {
		bssid := [6]byte{0x02, 0, 0, 0, byte(i >> 8), byte(i)}
		inv.ObserveBeacon(testBeacon(bssid, 0, testIE(0, 'a')), -50, 0, 1, base.Add(time.Duration(i)*time.Millisecond))
	}
	if inv.Len() > apInventoryLimit {
		t.Fatalf("inventory grew to %d, limit %d", inv.Len(), apInventoryLimit)
	}
	if inv.Evicted() == 0 {
		t.Fatal("expected evictions")
	}
}

func TestInventoryStationLimitPerAP(t *testing.T) {
	inv := newAPInventory()
	inv.ObserveBeacon(testBeacon(testBSSID, 0, testIE(0, 'a')), -50, 0, 1, time.Now())
	for i := 0; i < apClientLimit+20; i++ {
		inv.ObserveStation(testDataToAP(testBSSID, [6]byte{0x02, 0, 0, 0, byte(i >> 8), byte(i)}))
	}
	if got := inv.Snapshot(APSortSignal)[0].Clients; got != apClientLimit {
		t.Fatalf("clients = %d, want cap %d", got, apClientLimit)
	}
}

func TestSnapshotOrdering(t *testing.T) {
	inv := newAPInventory()
	now := time.Now()
	add := func(last byte, ssid string, rssi int8) {
		inv.ObserveBeacon(testBeacon([6]byte{2, 0, 0, 0, 0, last}, 0, testIE(0, []byte(ssid)...)), rssi, 0, 1, now)
	}
	add(1, "bravo", -80)
	add(2, "alpha", -40)
	add(3, "charlie", 0) // unknown signal sorts last
	names := func(o APSort) string {
		out := ""
		for _, ap := range inv.Snapshot(o) {
			out += ap.SSID[:1]
		}
		return out
	}
	if got := names(APSortSignal); got != "abc" {
		t.Errorf("by signal: %s", got)
	}
	if got := names(APSortName); got != "abc" {
		t.Errorf("by name: %s", got)
	}
}

func TestSecurityCountsAndChannelOccupancy(t *testing.T) {
	aps := []APRecord{{Security: "OPEN", Channel: 1}, {Security: "WPA2-PSK", Channel: 6}, {Security: "WPA2-PSK", Channel: 6}}
	sec := securityCounts(aps)
	if sec[0].Name != "WPA2-PSK" || sec[0].Packets != 2 {
		t.Errorf("security counts: %+v", sec)
	}
	occ := channelOccupancy(aps)
	if occ[0].Channel != 6 || occ[0].Packets != 2 {
		t.Errorf("occupancy: %+v", occ)
	}
}

func TestParseRSNCipherSuitesDetectsTKIP(t *testing.T) {
	body := []byte{
		1, 0, // version
		0x00, 0x0f, 0xac, 2, // group cipher: TKIP
		1, 0, // one pairwise suite
		0x00, 0x0f, 0xac, 2, // pairwise cipher: TKIP
	}
	got := parseRSNCipherSuites(body, [3]byte{0x00, 0x0f, 0xac})
	if len(got) != 2 || got[0] != "TKIP" || got[1] != "TKIP" {
		t.Fatalf("TKIP cipher suites = %v", got)
	}
	if got := parseRSNCipherSuites(body, [3]byte{0x00, 0x50, 0xf2}); len(got) != 0 {
		t.Fatalf("RSN OUI should not be parsed as WPA1: %v", got)
	}
}

func TestParseBeaconIESReportsTKIPCipher(t *testing.T) {
	body := []byte{
		1, 0,
		0x00, 0x0f, 0xac, 2,
		1, 0,
		0x00, 0x0f, 0xac, 2,
		1, 0,
		0x00, 0x0f, 0xac, 2,
		0, 0,
	}
	info := parseBeaconIEs(capabilityPrivacy, testIE(48, body...))
	if info.Cipher != "TKIP" {
		t.Fatalf("cipher = %q, want TKIP", info.Cipher)
	}
}
