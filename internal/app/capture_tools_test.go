package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExportAndClearCurrentCapture(t *testing.T) {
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
	if captureFileOpen() {
		t.Fatal("test requires a closed capture file")
	}
	oldRunning := captureRunning.Load()
	captureRunning.Store(false)
	t.Cleanup(func() { captureRunning.Store(oldRunning) })

	source := filepath.Join("pcapng", "test-capture.pcapng")
	if err := openCaptureFile(source); err != nil {
		t.Fatal(err)
	}
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatal(err)
	}
	trackContent := []byte("{\"version\":1,\"source\":\"receiver_position\"}\n")
	if err := os.WriteFile(source+".gps.jsonl", trackContent, 0o600); err != nil {
		t.Fatalf("write GPS sidecar fixture: %v", err)
	}
	exported, err := exportCurrentCapture()
	if err != nil {
		t.Fatalf("export capture: %v", err)
	}
	if _, err := os.Stat(exported); err != nil {
		t.Fatalf("exported copy not found: %v", err)
	}
	exportedTrack, err := os.ReadFile(exported + ".gps.jsonl")
	if err != nil || string(exportedTrack) != string(trackContent) {
		t.Fatalf("exported GPS sidecar = %q, err=%v", exportedTrack, err)
	}
	if err := clearCurrentCapture(); err != nil {
		t.Fatalf("clear current capture: %v", err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("source capture should be deleted, stat error = %v", err)
	}
	if _, err := os.Stat(source + ".gps.jsonl"); !os.IsNotExist(err) {
		t.Fatalf("source GPS sidecar should be deleted, stat error = %v", err)
	}
	if _, err := os.Stat(exported); err != nil {
		t.Fatalf("exported copy should remain after clearing source: %v", err)
	}
	if currentCapturePath() != "" {
		t.Fatalf("current capture path = %q, want empty", currentCapturePath())
	}
}
