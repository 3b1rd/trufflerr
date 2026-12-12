package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	return openCaptureFileWithLinkType(path, linkTypeIEEE80211Radiotap)
}

func openCaptureFileWithLinkType(path string, linkType uint16) error {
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
	writer, err := NewPcapNGWriterWithLinkType(path, linkType)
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
	path := capturePath
	n := atomic.LoadUint64(&packetsWritten)
	if pcapWriter == nil {
		frameMu.Unlock()
		flushNetworkIntelligence()
		return path, n, nil
	}
	writer := pcapWriter
	pcapWriter = nil
	closeErr := writer.Close()
	vendorIndex.Flush()
	frameMu.Unlock()
	flushNetworkIntelligence()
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

// nextCapturePath returns a unique timestamped filename. The empty
// interface argument keeps this helper useful for tests and explicit callers.
func nextCapturePath() string {
	return nextCapturePathForInterface("")
}

// nextCapturePathForInterface includes a sanitized interface name so captures
// from different network adapters are easy to distinguish in the file list.
func nextCapturePathForInterface(iface string) string {
	return nextCapturePathForInterfaceAt(iface, time.Now())
}

// nextCapturePathForInterfaceAt keeps filename generation deterministic for
// tests while using the compact YYMMDD_HHMM format in production.
func nextCapturePathForInterfaceAt(iface string, started time.Time) string {
	base := started.Format("060102_1504")
	if safeIface := sanitizeCaptureInterfaceName(iface); safeIface != "" {
		base += "_" + safeIface
	}
	candidate := filepath.Join(storage.PcapDir, base+".pcapng")
	for suffix := 1; ; suffix++ {
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		} else if err != nil {
			return candidate
		}
		candidate = filepath.Join(storage.PcapDir, fmt.Sprintf("%s_%02d.pcapng", base, suffix))
	}
}

// sanitizeCaptureInterfaceName keeps interface names readable while ensuring
// that they cannot introduce path separators or other unsafe filename chars.
func sanitizeCaptureInterfaceName(iface string) string {
	var b strings.Builder
	lastSeparator := false
	for _, r := range strings.TrimSpace(iface) {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if valid {
			b.WriteRune(r)
			lastSeparator = false
			continue
		}
		if b.Len() > 0 && !lastSeparator {
			b.WriteByte('_')
			lastSeparator = true
		}
	}
	return strings.Trim(b.String(), "._-")
}

// takeInitialCapturePath consumes the optional CLI output path once.
// Explicit -out paths are preserved; generated paths include the interface.
func takeInitialCapturePath(iface string) string {
	frameMu.Lock()
	defer frameMu.Unlock()
	if initialCaptureOutput != "" {
		path := initialCaptureOutput
		initialCaptureOutput = ""
		return path
	}
	return nextCapturePathForInterface(iface)
}
