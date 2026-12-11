package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"trufflerr/internal/storage"
)

var (
	// frameMu keeps a complete frame (pcap write + parser/index updates)
	// on one side of a file boundary. Stop/save and start-new-file take
	// the exclusive lock; the packet loop takes the shared lock.
	frameMu              sync.RWMutex
	pcapWriter           *PcapNGWriter
	capturePath          string
	packetsWritten       uint64
	initialCaptureOutput string
	vendorIndex          = storage.NewVendorIndex()
)

var errCaptureAlreadyOpen = errors.New("capture file is already open; save and stop it first")

// openCaptureFile starts a new pcapng file. The caller must not enable
// packet processing until this function has returned successfully.
func openCaptureFile(path string) error {
	frameMu.Lock()
	defer frameMu.Unlock()
	if pcapWriter != nil {
		return errCaptureAlreadyOpen
	}
	if path == "" {
		path = nextCapturePath()
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create capture directory: %w", err)
		}
	}
	writer, err := NewPcapNGWriter(path)
	if err != nil {
		return err
	}
	pcapWriter = writer
	capturePath = path
	atomic.StoreUint64(&packetsWritten, 0)
	vendorIndex.BeginCaptureFile(path)
	return nil
}

// closeCaptureFile forms a hard boundary: all in-flight frame parsing
// has completed before the writer is closed and vendor indexes receive
// the final on-disk size. It is safe to call more than once.
func closeCaptureFile() (string, uint64, error) {
	frameMu.Lock()
	defer frameMu.Unlock()
	path := capturePath
	n := atomic.LoadUint64(&packetsWritten)
	if pcapWriter == nil {
		return path, n, nil
	}
	writer := pcapWriter
	pcapWriter = nil
	closeErr := writer.Close()
	vendorIndex.Flush()
	return path, n, closeErr
}

func captureFileOpen() bool {
	frameMu.RLock()
	defer frameMu.RUnlock()
	return pcapWriter != nil
}

func currentCapturePath() string {
	frameMu.RLock()
	defer frameMu.RUnlock()
	return capturePath
}

func currentCaptureName() string {
	path := currentCapturePath()
	if path == "" {
		return "none"
	}
	return filepath.Base(path)
}

// flushCapture periodically commits buffered pcapng blocks. A power
// cut can still lose the last interval, but not the entire session.
func flushCapture() error {
	frameMu.Lock()
	defer frameMu.Unlock()
	if pcapWriter == nil {
		return nil
	}
	return pcapWriter.Flush()
}

// nextCapturePath returns a unique timestamped filename without the
// application name in it. Directory sorting already separates files.
func nextCapturePath() string {
	stamp := time.Now().Format("20060102_150405")
	candidate := filepath.Join(storage.PcapDir, stamp+".pcapng")
	for suffix := 1; ; suffix++ {
		if _, err := os.Stat(candidate); err != nil {
			return candidate
		}
		candidate = filepath.Join(storage.PcapDir, fmt.Sprintf("%s_%02d.pcapng", stamp, suffix))
	}
}

// takeInitialCapturePath consumes the optional CLI output path once.
// Subsequent recordings always use unique timestamped paths.
func takeInitialCapturePath() string {
	frameMu.Lock()
	defer frameMu.Unlock()
	if initialCaptureOutput != "" {
		path := initialCaptureOutput
		initialCaptureOutput = ""
		return path
	}
	return nextCapturePath()
}
