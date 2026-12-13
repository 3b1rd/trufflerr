package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeWiFiCapture(t *testing.T, path string) {
	t.Helper()
	w, err := NewPcapNGWriterWithLinkType(path, linkTypeIEEE80211Radiotap)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	beacon := testBeacon(testBSSID, capabilityPrivacy, testIE(0, []byte("Office")...), testRSN([]byte{8}, rsnCapMFPRequired))
	frames := [][]byte{
		withRadiotap(5180, -52, beacon),
		withRadiotap(5180, -50, beacon),
		withRadiotap(5180, -60, testDataToAP(testBSSID, testSTA)),
		{0, 0}, // unusable radiotap: counted as skipped, never fatal
	}
	for i, f := range frames {
		if err := w.WritePacket(t0.Add(time.Duration(i)*time.Second), f); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeWiFiCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wifi.pcapng")
	writeWiFiCapture(t, path)

	rep, err := analyzeCapture(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Traffic.Packets != 3 || rep.Skipped != 1 || rep.Partial {
		t.Fatalf("packets=%d skipped=%d partial=%v", rep.Traffic.Packets, rep.Skipped, rep.Partial)
	}
	if len(rep.Links) != 1 || rep.Links[0] != "802.11 radiotap" {
		t.Errorf("links: %v", rep.Links)
	}
	if rep.Traffic.DurationSec != 2 {
		t.Errorf("duration = %v: packet timestamps from the file must be used", rep.Traffic.DurationSec)
	}
	if len(rep.AccessPoint) != 1 {
		t.Fatalf("APs: %+v", rep.AccessPoint)
	}
	ap := rep.AccessPoint[0]
	if ap.SSID != "Office" || ap.Channel != 36 || ap.Band != "5G" || ap.Security != "WPA3-SAE" || ap.Clients != 1 || ap.Beacons != 2 {
		t.Errorf("AP: %+v", ap)
	}
	if rep.Traffic.Channels[0].Channel != 36 {
		t.Errorf("channel stats should come from radiotap: %+v", rep.Traffic.Channels)
	}
	if rep.Traffic.RSSI == nil || rep.Traffic.RSSI.Max != -50 {
		t.Errorf("rssi: %+v", rep.Traffic.RSSI)
	}
	if len(rep.Security) != 1 || rep.Security[0].Name != "WPA3-SAE" {
		t.Errorf("security: %+v", rep.Security)
	}
}

func TestAnalyzeEthernetCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eth.pcapng")
	w, _ := NewPcapNGWriterWithLinkType(path, linkTypeEthernet)
	now := time.Now()
	for i := 0; i < 5; i++ {
		if err := w.WritePacket(now.Add(time.Duration(i)*time.Second), testEthernetIPv4Frame(6, 40000, 80, 0)); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	rep, err := analyzeCapture(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Traffic.Packets != 5 || rep.Traffic.Protocols[0].Name != "HTTP" || len(rep.Traffic.Conversations) != 1 {
		t.Fatalf("unexpected report: %+v", rep.Traffic)
	}
}

// A power cut leaves a half-written final block. Everything before it must
// still be reported, with a warning, instead of the old all-or-nothing "ERR".
func TestAnalyzeTruncatedCaptureKeepsGoodPackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cut.pcapng")
	writeWiFiCapture(t, path)
	st, _ := os.Stat(path)
	if err := os.Truncate(path, st.Size()-7); err != nil {
		t.Fatal(err)
	}
	rep, err := analyzeCapture(context.Background(), path, nil)
	if err != nil {
		t.Fatalf("truncated file must not be a hard error: %v", err)
	}
	if !rep.Partial || !strings.Contains(rep.Warning, "damaged") || rep.Traffic.Packets == 0 {
		t.Fatalf("partial=%v warning=%q packets=%d", rep.Partial, rep.Warning, rep.Traffic.Packets)
	}
}

func TestAnalyzeRejectsNonCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pcapng")
	_ = os.WriteFile(path, []byte("hello, I am not a capture file at all"), 0o644)
	if _, err := analyzeCapture(context.Background(), path, nil); err == nil {
		t.Fatal("expected an error for a non-pcapng file")
	}
	if _, err := analyzeCapture(context.Background(), filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Fatal("expected an error for a missing file")
	}
	empty := filepath.Join(t.TempDir(), "empty.pcapng")
	_ = os.WriteFile(empty, nil, 0o644)
	if rep, err := analyzeCapture(context.Background(), empty, nil); err != nil || rep.Traffic.Packets != 0 {
		t.Fatalf("empty file: %v %+v", err, rep)
	}
}

func TestAnalyzeCancellationAndProgress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.pcapng")
	w, _ := NewPcapNGWriterWithLinkType(path, linkTypeEthernet)
	frame := testEthernetIPv4Frame(17, 1, 2, 0)
	for i := 0; i < 1000; i++ {
		_ = w.WritePacket(time.Now(), frame)
	}
	_ = w.Close()

	var calls int
	var lastDone, lastTotal int64
	rep, err := analyzeCapture(context.Background(), path, func(done, total int64) {
		calls++
		lastDone, lastTotal = done, total
	})
	if err != nil || rep.Traffic.Packets != 1000 {
		t.Fatalf("%v %d", err, rep.Traffic.Packets)
	}
	if calls < 2 || lastDone != lastTotal || lastTotal == 0 {
		t.Errorf("progress calls=%d done=%d total=%d", calls, lastDone, lastTotal)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = analyzeCapture(ctx, path, nil)
	if err != nil || !rep.Partial || rep.Warning != "analysis cancelled" {
		t.Fatalf("cancelled analysis: %v partial=%v %q", err, rep.Partial, rep.Warning)
	}
}

func TestAnalysisManagerCachesAndRunsOneAtATime(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.pcapng"), filepath.Join(dir, "b.pcapng")
	writeWiFiCapture(t, a)
	writeWiFiCapture(t, b)

	var mu sync.Mutex
	runs := map[string]int{}
	release := make(chan struct{})
	m := newAnalysisManager(4)
	m.run = func(ctx context.Context, path string, progress func(int64, int64)) (CaptureReport, error) {
		mu.Lock()
		runs[filepath.Base(path)]++
		mu.Unlock()
		if filepath.Base(path) == "a.pcapng" {
			select { // a slow analysis that only ends when cancelled
			case <-ctx.Done():
				return CaptureReport{Partial: true}, nil
			case <-release:
			}
		}
		return CaptureReport{File: filepath.Base(path)}, nil
	}

	jobA, err := m.get(a)
	if err != nil {
		t.Fatal(err)
	}
	if jobA2, _ := m.get(a); jobA2 != jobA {
		t.Fatal("a running job must be reused")
	}
	jobB, _ := m.get(b) // starting B cancels A
	waitFinished(t, jobB)
	waitFinished(t, jobA)
	if again, _ := m.get(a); again == jobA {
		t.Fatal("a cancelled job must not be served from the cache")
	}
	close(release)
	if cached, _ := m.get(b); cached != jobB {
		t.Fatal("a finished job must be cached")
	}
	mu.Lock()
	defer mu.Unlock()
	if runs["b.pcapng"] != 1 {
		t.Errorf("b analyzed %d times, want 1", runs["b.pcapng"])
	}
}

func TestAnalysisManagerInvalidatesWhenFileChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.pcapng")
	writeWiFiCapture(t, path)
	m := newAnalysisManager(4)
	first, _ := m.get(path)
	waitFinished(t, first)
	if err := os.Truncate(path, 100); err != nil {
		t.Fatal(err)
	}
	second, _ := m.get(path)
	if first == second {
		t.Fatal("a modified file must be re-analyzed")
	}
	m.forget(path)
	if len(m.jobs) != 0 {
		t.Fatalf("forget left %d jobs", len(m.jobs))
	}
	if _, err := m.get(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("missing file should error")
	}
}

func TestAnalysisManagerEvictsOldest(t *testing.T) {
	dir := t.TempDir()
	m := newAnalysisManager(2)
	m.run = func(context.Context, string, func(int64, int64)) (CaptureReport, error) { return CaptureReport{}, nil }
	for _, n := range []string{"1", "2", "3"} {
		p := filepath.Join(dir, n+".pcapng")
		_ = os.WriteFile(p, []byte(n), 0o644)
		j, _ := m.get(p)
		waitFinished(t, j)
	}
	if len(m.jobs) != 2 {
		t.Fatalf("cache holds %d jobs, want 2", len(m.jobs))
	}
}

func TestJobStateReportsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.pcapng")
	_ = os.WriteFile(path, []byte("x"), 0o644)
	m := newAnalysisManager(1)
	m.run = func(context.Context, string, func(int64, int64)) (CaptureReport, error) {
		return CaptureReport{}, errors.New("boom")
	}
	j, _ := m.get(path)
	waitFinished(t, j)
	if st := j.state(); !st.Finished || st.Err == nil || st.Percent != 100 {
		t.Fatalf("state: %+v", st)
	}
}

func waitFinished(t *testing.T, j *analysisJob) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !j.finished.Load() {
		if time.Now().After(deadline) {
			t.Fatal("job did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestReportSectionsAndExport(t *testing.T) {
	root := t.TempDir()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil { // storage.PcapDir is a relative constant
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	src := filepath.Join(root, "session.pcapng")
	writeWiFiCapture(t, src)
	rep, err := analyzeCapture(context.Background(), src, nil)
	if err != nil {
		t.Fatal(err)
	}
	titles := map[string]bool{}
	for _, s := range captureSections(rep) {
		titles[s.Title] = true
		if len(s.Rows) == 0 {
			t.Errorf("section %q is empty", s.Title)
		}
	}
	for _, want := range []string{"File", "Summary", "Protocols", "Radio", "Wi-Fi survey", "Access points"} {
		if !titles[want] {
			t.Errorf("missing section %q (have %v)", want, titles)
		}
	}

	textPath, err := exportCaptureReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := os.ReadFile(textPath)
	for _, want := range []string{"Trufflerr capture report: session.pcapng", "Office", "WPA3-SAE"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("text report lacks %q", want)
		}
	}
	jsonBytes, err := os.ReadFile(strings.TrimSuffix(textPath, ".txt") + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var back CaptureReport
	if err := json.Unmarshal(jsonBytes, &back); err != nil || back.Traffic.Packets != 3 {
		t.Fatalf("json export: %v %+v", err, back.Traffic.Packets)
	}
	if _, err := os.Stat(textPath + ".tmp"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
	if _, err := exportCaptureReport(CaptureReport{File: "../evil"}); err == nil {
		t.Error("path traversal in the file name must be rejected")
	}
}

func TestFormatHelpers(t *testing.T) {
	if got := formatDuration(3725); got != "1h02m" {
		t.Errorf("duration: %s", got)
	}
	if got := formatDuration(75); got != "1m15s" {
		t.Errorf("duration: %s", got)
	}
	if got := formatDuration(0.2); got != "0s" && got != "<1s" {
		t.Errorf("duration: %s", got)
	}
	if got := formatBitrate(2_500_000); got != "2.50 Mb/s" {
		t.Errorf("bitrate: %s", got)
	}
	if got := formatShare(1, 1000); got != "<1%" {
		t.Errorf("share: %s", got)
	}
	if got := formatShare(1, 0); got != "0%" {
		t.Errorf("share: %s", got)
	}
}
