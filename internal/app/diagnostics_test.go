package app

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureStorageGuardRejectsBelowConfiguredMinimum(t *testing.T) {
	oldMax := captureMaxFileBytes.Load()
	oldMin := captureMinFreeBytes.Load()
	oldLow := captureStorageLow.Load()
	t.Cleanup(func() {
		configureCaptureStorage(oldMax, oldMin)
		captureStorageLow.Store(oldLow)
	})

	root := t.TempDir()
	free, err := availableDiskBytes(root)
	if err != nil {
		t.Fatal(err)
	}
	configureCaptureStorage(0, free+1)
	if err := captureStorageAllowsWrite(root); err == nil {
		t.Fatalf("captureStorageAllowsWrite(%q) unexpectedly allowed a write with %d free bytes", root, free)
	}
	if !captureStorageLow.Load() {
		t.Fatal("storage guard did not mark storage as low")
	}
	if got := captureDiagnosticsSnapshot().FreeDiskBytes; got != free {
		t.Fatalf("reported free bytes = %d, want %d", got, free)
	}
}

func TestCaptureWriteErrorStopsCaptureAndIsVisibleInDiagnostics(t *testing.T) {
	oldRunning := captureRunning.Load()
	oldErrors := captureWriteErrors.Load()
	oldFailed := captureWriteFailed.Load()
	t.Cleanup(func() {
		captureRunning.Store(oldRunning)
		captureWriteErrors.Store(oldErrors)
		captureWriteFailed.Store(oldFailed)
	})

	captureRunning.Store(true)
	noteCaptureWriteError()
	if captureRunning.Load() {
		t.Fatal("capture remained active after a write error")
	}
	if !captureDiagnosticsSnapshot().WriteFailed {
		t.Fatal("diagnostics did not report the failed write state")
	}
}

func TestLowStoragePauseDoesNotBecomeAWriteFailure(t *testing.T) {
	oldMax := captureMaxFileBytes.Load()
	oldMin := captureMinFreeBytes.Load()
	oldLow := captureStorageLow.Load()
	oldRunning := captureRunning.Load()
	oldFailed := captureWriteFailed.Load()
	oldWriteErrors := captureWriteErrors.Load()
	root := t.TempDir()
	path := root + "/capture.pcapng"
	configureCaptureStorage(0, 0)
	if err := openCaptureFileWithLinkType(path, linkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		captureRunning.Store(false)
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		configureCaptureStorage(oldMax, oldMin)
		captureStorageLow.Store(oldLow)
		captureRunning.Store(oldRunning)
		captureWriteFailed.Store(oldFailed)
		captureWriteErrors.Store(oldWriteErrors)
	})

	free, err := availableDiskBytes(root)
	if err != nil {
		t.Fatal(err)
	}
	captureMinFreeBytes.Store(free + 1)
	if _, err := refreshCaptureStorage(path); err != nil {
		t.Fatal(err)
	}
	captureRunning.Store(true)
	handleEthernetFrame([]byte{1, 2, 3, 4})
	if captureRunning.Load() {
		t.Fatal("capture remained active after the storage guard tripped")
	}
	if captureWriteFailed.Load() || captureWriteErrors.Load() != oldWriteErrors {
		t.Fatal("a storage guard pause was incorrectly recorded as a PCAPNG write failure")
	}
}

func TestWriteFailureCanStartFreshCaptureAfterSave(t *testing.T) {
	oldOutput := initialCaptureOutput
	oldRunning := captureRunning.Load()
	oldFailed := captureWriteFailed.Load()
	t.Cleanup(func() {
		captureRunning.Store(false)
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		initialCaptureOutput = oldOutput
		captureWriteFailed.Store(oldFailed)
		captureRunning.Store(oldRunning)
	})

	root := t.TempDir()
	configureCaptureStorage(0, 0)
	if err := openCaptureFileWithLinkType(filepath.Join(root, "failed.pcapng"), linkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	controller := newController("eth0", nil, 300*time.Millisecond, FilterConfig{})
	captureRunning.Store(true)
	noteCaptureWriteError()
	if _, _, err := controller.SaveAndStop(); err != nil {
		t.Fatal(err)
	}
	initialCaptureOutput = filepath.Join(root, "fresh.pcapng")
	if _, err := controller.StartNewFile(); err != nil {
		t.Fatalf("start fresh capture after save: %v", err)
	}
	if !captureRunning.Load() || captureWriteFailed.Load() {
		t.Fatal("fresh capture did not clear the prior write failure")
	}
}
