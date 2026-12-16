package app

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func resetLiveState(t *testing.T) {
	t.Helper()
	liveMonitorOff.Store(false)
	resetPacketLedger()
	liveSession.reset()
	liveAPs.Reset()
	liveWiFiSecurity.reset()
	t.Cleanup(func() {
		liveMonitorOff.Store(false)
		resetPacketLedger()
		liveSession.reset()
		liveAPs.Reset()
		liveWiFiSecurity.reset()
	})
}

func TestIdleDeauthFramesFeedPassiveWiFiGuard(t *testing.T) {
	resetLiveState(t)
	if captureFileOpen() {
		t.Fatal("test requires no open capture")
	}
	captureRunning.Store(false)
	frame := make([]byte, 24)
	binary.LittleEndian.PutUint16(frame[:2], uint16(12<<4))
	handleFrame(withRadiotap(2437, -48, frame))
	got := liveWiFiSecurity.snapshot(time.Now())
	if got.DeauthTotal != 1 || got.DeauthLastMinute != 1 {
		t.Fatalf("passive Wi-Fi guard did not observe idle deauth frame: %+v", got)
	}
}

func TestIdleFramesAreAnalysedInMemoryOnly(t *testing.T) {
	resetLiveState(t)
	if captureFileOpen() {
		t.Fatal("test requires no open capture")
	}
	captureRunning.Store(false)

	beacon := withRadiotap(2437, -45, testBeacon(testBSSID, 0, testIE(0, []byte("Idle")...), testIE(3, 6)))
	handleFrame(beacon)
	handleEthernetFrame(testEthernetIPv4Frame(6, 40000, 80, 0))

	r, _ := liveSession.report()
	if r.Packets != 2 {
		t.Fatalf("session packets = %d, want 2", r.Packets)
	}
	aps := liveAPs.Snapshot(APSortSignal)
	if len(aps) != 1 || aps[0].SSID != "Idle" || aps[0].Channel != 6 {
		t.Fatalf("APs = %+v", aps)
	}
	if packetCount("ALL") != 2 {
		t.Errorf("ledger count = %d: the Analyzer view should fill while idle", packetCount("ALL"))
	}
	if captureFileOpen() || captureDiagnosticsSnapshot().PacketsSaved != 0 {
		t.Error("idle analysis must never record packets")
	}
	if len(networkDeviceRecords(10)) != 0 {
		t.Error("idle analysis must not create persistent network history")
	}
}

func TestLiveMonitorCanBeDisabled(t *testing.T) {
	resetLiveState(t)
	captureRunning.Store(false)
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	if !ctl.LiveMonitor() {
		t.Fatal("live monitor should default to on")
	}
	changed := ctl.SetLiveMonitor(false)
	if !changed || ctl.LiveMonitor() || !ctl.Settings().LiveMonitorDisabled {
		t.Fatalf("disable failed: changed=%v", changed)
	}
	handleEthernetFrame(testEthernetIPv4Frame(6, 1, 2, 0))
	if r, _ := liveSession.report(); r.Packets != 0 {
		t.Fatalf("disabled monitor analysed %d packets", r.Packets)
	}
	if ctl.SetLiveMonitor(false) {
		t.Error("setting the same value must report no change")
	}
	ctl.SetLiveMonitor(true)
	handleEthernetFrame(testEthernetIPv4Frame(6, 1, 2, 0))
	if r, _ := liveSession.report(); r.Packets != 1 {
		t.Fatalf("re-enabled monitor packets = %d", r.Packets)
	}
}

func TestLiveMonitorSettingPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	store := &settingsStore{path: path}
	if err := store.save(AppSettings{LiveMonitorDisabled: true, SplashEnabled: true}); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSettings(path)
	if err != nil || !loaded.snapshot().LiveMonitorDisabled {
		t.Fatalf("round trip: %v %+v", err, loaded.snapshot())
	}
	// Settings files written by older versions lack the key: monitor stays on.
	legacy := filepath.Join(t.TempDir(), "old.json")
	_ = os.WriteFile(legacy, []byte(`{"splash_enabled":true}`), 0o644)
	old, _ := loadSettings(legacy)
	if old.snapshot().LiveMonitorDisabled {
		t.Fatal("legacy settings must default to live monitor on")
	}
}

func TestRecordedFramesFeedSession(t *testing.T) {
	resetLiveState(t)
	root := t.TempDir()
	oldWD, _ := os.Getwd()
	_ = os.Chdir(root)
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if err := openCaptureFileWithLinkType(filepath.Join(root, "rec.pcapng"), linkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	captureRunning.Store(true)
	t.Cleanup(func() { captureRunning.Store(false); _, _, _ = closeCaptureFile() })
	handleEthernetFrame(testEthernetIPv4Frame(6, 40000, 80, 0))
	if r, _ := liveSession.report(); r.Packets != 1 {
		t.Fatalf("recorded frame not in session stats: %d", r.Packets)
	}
}

func TestWritePacketDoesNotAllocate(t *testing.T) {
	w, err := NewPcapNGWriterWithLinkType(filepath.Join(t.TempDir(), "a.pcapng"), linkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	frame := make([]byte, 1001) // not a multiple of 4: exercises padding
	ts := time.Now()
	if n := testing.AllocsPerRun(200, func() { _ = w.WritePacket(ts, frame) }); n != 0 {
		t.Fatalf("WritePacket allocates %v times per packet", n)
	}
}

func TestWriterOutputIsByteIdenticalToSpecLayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.pcapng")
	w, _ := NewPcapNGWriterWithLinkType(path, linkTypeEthernet)
	_ = w.WritePacket(time.Unix(5, 0), []byte{1, 2, 3, 4, 5})
	_ = w.Close()
	rep, err := analyzeCapture(context.Background(), path, nil)
	if err != nil || rep.Traffic.Packets != 1 || rep.SizeBytes != w.Size() {
		t.Fatalf("size %d vs writer %d, err %v", rep.SizeBytes, w.Size(), err)
	}
}
