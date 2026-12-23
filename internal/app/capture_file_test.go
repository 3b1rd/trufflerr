package app

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCaptureFileCloseAndReopen(t *testing.T) {
	oldRunning := captureRunning.Load()
	t.Cleanup(func() {
		captureRunning.Store(false)
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		captureRunning.Store(oldRunning)
	})

	first := filepath.Join(t.TempDir(), "first.pcapng")
	if err := openCaptureFile(first); err != nil {
		t.Fatal(err)
	}
	captureRunning.Store(true)
	handleFrame([]byte{0}) // deliberately truncated frame; still written raw to pcap
	if got := atomicLoadPackets(); got != 1 {
		t.Fatalf("packets = %d, want 1", got)
	}
	path, n, err := closeCaptureFile()
	if err != nil {
		t.Fatal(err)
	}
	if path != first || n != 1 {
		t.Fatalf("closed %q/%d, want %q/1", path, n, first)
	}
	if _, err := os.Stat(first); err != nil {
		t.Fatalf("closed pcap missing: %v", err)
	}
	if captureFileOpen() {
		t.Fatal("writer should be nil after close")
	}

	second := filepath.Join(t.TempDir(), "second.pcapng")
	if err := openCaptureFile(second); err != nil {
		t.Fatal(err)
	}
	if currentCapturePath() != second {
		t.Fatalf("current path = %q, want %q", currentCapturePath(), second)
	}
	if got := atomicLoadPackets(); got != 0 {
		t.Fatalf("new file packet count = %d, want 0", got)
	}
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatal(err)
	}
}

func TestNextCapturePathIncludesSanitizedInterface(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll("pcapng", 0o755); err != nil {
		t.Fatal(err)
	}

	first := nextCapturePathForInterface("wlan/0 name")
	base := filepath.Base(first)
	if !strings.HasSuffix(base, "_wlan_0_name.pcapng") {
		t.Fatalf("capture filename = %q, want sanitized interface suffix", base)
	}
	if err := os.WriteFile(first, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	second := nextCapturePathForInterface("wlan/0 name")
	if !strings.HasSuffix(filepath.Base(second), "_wlan_0_name_01.pcapng") {
		t.Fatalf("duplicate capture filename = %q, want _01 suffix", filepath.Base(second))
	}
}

func TestNextCapturePathUsesCompactTimestampAndInterface(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll("pcapng", 0o755); err != nil {
		t.Fatal(err)
	}

	started := time.Date(2026, time.December, 11, 21, 15, 59, 0, time.Local)
	first := nextCapturePathForInterfaceAt("wlan0", started)
	if got, want := filepath.ToSlash(first), "pcapng/261211_2115_wlan0.pcapng"; got != want {
		t.Fatalf("first capture path = %q, want %q", got, want)
	}
	if err := os.WriteFile(first, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	second := nextCapturePathForInterfaceAt("wlan0", started)
	if got, want := filepath.ToSlash(second), "pcapng/261211_2115_wlan0_01.pcapng"; got != want {
		t.Fatalf("duplicate capture path = %q, want %q", got, want)
	}
}

func TestSanitizeCaptureInterfaceName(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"wlan0", "wlan0"},
		{"enp3s0", "enp3s0"},
		{"wlan/0 name", "wlan_0_name"},
		{"../../", ""},
		{"", ""},
	} {
		if got := sanitizeCaptureInterfaceName(tc.in); got != tc.want {
			t.Errorf("sanitizeCaptureInterfaceName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func atomicLoadPackets() uint64 { return atomic.LoadUint64(&packetsWritten) }

func TestNextCapturePathUsesBareTimestampAndSuffix(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll(filepath.Dir(nextCapturePath()), 0o755); err != nil {
		t.Fatal(err)
	}
	first := nextCapturePath()
	if filepath.Base(first)[:9] == "trufflerr" {
		t.Fatalf("capture name still has application prefix: %s", first)
	}
	if err := os.WriteFile(first, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	second := nextCapturePath()
	if second == first || filepath.Ext(second) != ".pcapng" {
		t.Fatalf("next capture path = %q, want a distinct .pcapng path", second)
	}
}

func TestCaptureFileRollsOverAtConfiguredSize(t *testing.T) {
	oldInterface := activeCaptureInterface
	oldMax := captureMaxFileBytes.Load()
	oldMin := captureMinFreeBytes.Load()
	oldRollovers := captureRollovers.Load()
	oldStorageLow := captureStorageLow.Load()
	oldRunning := captureRunning.Load()
	root := t.TempDir()
	initialDir := filepath.Join(root, "custom")
	if err := os.MkdirAll(initialDir, 0o755); err != nil {
		t.Fatal(err)
	}
	activeCaptureInterface = "wlan0"
	configureCaptureStorage(70, 0)
	resetCaptureDiagnostics()
	t.Cleanup(func() {
		captureRunning.Store(false)
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		activeCaptureInterface = oldInterface
		configureCaptureStorage(oldMax, oldMin)
		captureRollovers.Store(oldRollovers)
		captureStorageLow.Store(oldStorageLow)
		captureRunning.Store(oldRunning)
	})

	initial := filepath.Join(initialDir, "initial.pcapng")
	if err := openCaptureFileWithLinkType(initial, linkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	captureRunning.Store(true)
	for i := 0; i < 2; i++ {
		frameMu.Lock()
		err := writeCapturePacketLocked([]byte{1, 2, 3, 4})
		frameMu.Unlock()
		if err != nil {
			t.Fatalf("write packet %d: %v", i+1, err)
		}
	}
	if got := captureRollovers.Load(); got != 1 {
		t.Fatalf("rollovers = %d, want 1", got)
	}
	if got := atomicLoadPackets(); got != 2 {
		t.Fatalf("session packets = %d, want 2", got)
	}
	if got := currentCapturePath(); got == initial {
		t.Fatalf("capture path did not advance after rollover: %s", got)
	}
	if filepath.Dir(currentCapturePath()) != initialDir {
		t.Fatalf("rollover moved out of the explicit output directory: %s", currentCapturePath())
	}
	if _, err := os.Stat(initial); err != nil {
		t.Fatalf("first segment missing: %v", err)
	}
	if _, err := os.Stat(currentCapturePath()); err != nil {
		t.Fatalf("second segment missing: %v", err)
	}
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatal(err)
	}
}

func TestOrphanTrackReservesCaptureName(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	path := nextCapturePathInDirForInterface(dir, "eth0", now)
	if err := os.WriteFile(path+".gps.jsonl", []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if nextCapturePathInDirForInterface(dir, "eth0", now) == path {
		t.Fatal("reused old track name")
	}
}

func TestFlushFailureStopsRecordingOnce(t *testing.T) {
	running, failed, count := captureRunning.Load(), captureWriteFailed.Load(), captureWriteErrors.Load()
	if err := openCaptureFile(filepath.Join(t.TempDir(), "flush.pcapng")); err != nil {
		t.Fatal(err)
	}
	defer func() {
		closeCaptureFile()
		captureRunning.Store(running)
		captureWriteFailed.Store(failed)
		captureWriteErrors.Store(count)
	}()
	captureRunning.Store(true)
	if err := pcapWriter.f.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := flushCapture(); err == nil {
			t.Fatal("missing flush failure")
		}
	}
	if captureRunning.Load() || !captureWriteFailed.Load() || captureWriteErrors.Load() != count+1 {
		t.Fatal("incorrect write failure state")
	}
}
