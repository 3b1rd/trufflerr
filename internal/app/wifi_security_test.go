package app

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func securityMgmtFrame(subtype uint16, source, bssid [6]byte) []byte {
	frame := make([]byte, 30)
	binary.LittleEndian.PutUint16(frame[:2], subtype<<4)
	copy(frame[10:16], source[:])
	copy(frame[16:22], bssid[:])
	return frame
}

func TestWiFiSecurityDetectsPerBSSIDDeauthBurst(t *testing.T) {
	var monitor wifiSecurityMonitor
	now := time.Unix(1_700_000_000, 0)
	bssid := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	other := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	source := [6]byte{0x02, 0x99, 0x88, 0x77, 0x66, 0x55}

	for i := 0; i < wifiDeauthBurstLimit+1; i++ {
		monitor.observeFrame(securityMgmtFrame(12, source, bssid), now.Add(time.Duration(i)*400*time.Millisecond))
	}
	for i := 0; i < wifiDeauthBurstLimit; i++ {
		monitor.observeFrame(securityMgmtFrame(12, source, other), now.Add(time.Duration(i)*400*time.Millisecond))
	}

	got := monitor.snapshot(now.Add(8 * time.Second))
	if got.DeauthTotal != 2*wifiDeauthBurstLimit+1 {
		t.Fatalf("deauth total = %d", got.DeauthTotal)
	}
	if !got.DeauthBurstDetected || len(got.DeauthBurstBSSIDs) != 1 || got.DeauthBurstBSSIDs[0] != formatMACBytes(bssid[:]) {
		t.Fatalf("unexpected burst classification: %+v", got)
	}
}

func TestWiFiSecurityCountsActualAuthFailuresAndProbeBursts(t *testing.T) {
	var monitor wifiSecurityMonitor
	now := time.Unix(1_700_000_100, 0)
	bssid := [6]byte{0x02, 0x10, 0x20, 0x30, 0x40, 0x50}
	source := [6]byte{0x02, 0x60, 0x70, 0x80, 0x90, 0xa0}

	authOK := securityMgmtFrame(11, source, bssid)
	binary.LittleEndian.PutUint16(authOK[28:30], 0)
	monitor.observeFrame(authOK, now)
	authFail := securityMgmtFrame(11, source, bssid)
	binary.LittleEndian.PutUint16(authFail[28:30], 17)
	monitor.observeFrame(authFail, now.Add(time.Second))

	for i := 0; i < wifiProbeBurstLimit+1; i++ {
		probe := securityMgmtFrame(4, source, [6]byte{})
		monitor.observeFrame(probe, now.Add(2*time.Second+time.Duration(i)*50*time.Millisecond))
	}

	got := monitor.snapshot(now.Add(5 * time.Second))
	if got.AuthFailTotal != 1 || got.AuthFailLastMinute != 1 {
		t.Fatalf("authentication failures = total:%d recent:%d", got.AuthFailTotal, got.AuthFailLastMinute)
	}
	if got.ProbeReqTotal != wifiProbeBurstLimit+1 || got.ProbeReqBursts != 1 || got.ProbeReqLastMinute != wifiProbeBurstLimit+1 {
		t.Fatalf("unexpected probe request counters: %+v", got)
	}
	if len(got.RecentEvents) != 2 {
		t.Fatalf("recent events = %v, want auth failure and probe burst", got.RecentEvents)
	}
}

func TestSecurityAPClassification(t *testing.T) {
	aps := []APRecord{
		{SSID: "Corp", BSSID: "02:00:00:00:00:01", Vendor: "Vendor A", Security: "WPA2-PSK", PMF: "required"},
		{SSID: "Corp", BSSID: "02:00:00:00:00:02", Vendor: "Vendor B", Security: "WEP"},
		{SSID: "Guest", BSSID: "02:00:00:00:00:03", Vendor: "Vendor C", Security: "OPEN"},
		{SSID: "Legacy", BSSID: "02:00:00:00:00:04", Vendor: "Vendor D", Security: "WPA2-PSK"},
	}
	suspicious, rogue, open, weak, pmfMissing := classifySecurityAPs(aps)
	if len(suspicious) != 2 || len(rogue) != 2 || len(open) != 1 || len(weak) != 1 || len(pmfMissing) != 1 {
		t.Fatalf("classification counts: suspicious=%d rogue=%d open=%d weak=%d pmfMissing=%d", len(suspicious), len(rogue), len(open), len(weak), len(pmfMissing))
	}
	changed := map[string]struct{}{"02:00:00:00:00:03": {}}
	merged := includeChangedAPProfiles(suspicious[:0], aps, changed)
	if len(merged) != 1 || merged[0].SSID != "Guest" {
		t.Fatalf("profile-change list was not merged: %+v", merged)
	}
}

func TestSecurityMonitorTracksProfileChangesPerBSSID(t *testing.T) {
	var monitor wifiSecurityMonitor
	now := time.Unix(1_700_000_200, 0)
	bssid := [6]byte{0x02, 0x22, 0x33, 0x44, 0x55, 0x66}
	frame := testBeacon(bssid, 0, testIE(0, []byte("Office")...))
	monitor.observeFrame(frame, now)

	changed := append([]byte(nil), frame...)
	binary.LittleEndian.PutUint16(changed[34:36], capabilityPrivacy)
	monitor.observeFrame(changed, now.Add(time.Second))

	got := monitor.changedAPProfileBSSIDs()
	if _, ok := got[formatMACBytes(bssid[:])]; !ok {
		t.Fatalf("BSSID profile change not tracked: %v", got)
	}
	if events := monitor.snapshot(now.Add(time.Second)).RecentEvents; len(events) != 1 {
		t.Fatalf("profile-change event missing: %v", events)
	}
}

func TestSecurityEndpointReturnsGroupedPassiveFindings(t *testing.T) {
	resetLiveState(t)
	bssid := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 1}
	oldLookup := liveAPs.lookup
	liveAPs.lookup = func([6]byte) (string, bool) { return "Vendor A", true }
	t.Cleanup(func() { liveAPs.lookup = oldLookup })
	liveAPs.ObserveBeacon(testBeacon(bssid, 0, testIE(0, []byte("OpenLab")...)), -45, 2412, 1, time.Now())
	deauthSource := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	liveWiFiSecurity.observeFrame(securityMgmtFrame(12, deauthSource, bssid), time.Now())

	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "security-test-session"))
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	login, err := client.Post(server.URL+"/api/login", "application/json", strings.NewReader(`{"pin":"12345678"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", login.StatusCode)
	}
	response, err := client.Get(server.URL + "/api/security")
	if err != nil {
		t.Fatalf("security endpoint: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("security endpoint status = %d", response.StatusCode)
	}
	var data webUISecurityData
	if err := json.NewDecoder(response.Body).Decode(&data); err != nil {
		t.Fatalf("decode security endpoint: %v", err)
	}
	if len(data.OpenAPs) != 1 || data.OpenAPs[0].SSID != "OpenLab" || data.ObservedAPs != 1 || data.DeauthFrames != 1 {
		t.Fatalf("unexpected AP/security findings: %+v", data)
	}

	statusResponse, err := client.Get(server.URL + "/api/status")
	if err != nil {
		t.Fatalf("status endpoint: %v", err)
	}
	defer statusResponse.Body.Close()
	var status webUICaptureStatus
	if err := json.NewDecoder(statusResponse.Body).Decode(&status); err != nil {
		t.Fatalf("decode capture status: %v", err)
	}
	if status.DeauthFrames != 1 || status.DeauthBurstDetected {
		t.Fatalf("security counters missing from capture status: %+v", status)
	}
}
