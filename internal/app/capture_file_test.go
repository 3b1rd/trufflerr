package app

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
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
