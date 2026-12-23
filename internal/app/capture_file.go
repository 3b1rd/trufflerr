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
	// frameMu keeps each complete frame (pcap write + parser/index updates)
	// on one side of a file boundary. Packet processing and file transitions
	// take the exclusive lock so writer state cannot change mid-frame.
	frameMu              sync.RWMutex
	pcapWriter           *PcapNGWriter
	capturePath          string
	packetsWritten       uint64
	captureFilePackets   uint64
	captureLinkType      uint16
	initialCaptureOutput string
	vendorIndex          = storage.NewVendorIndex()
)

var (
	errCaptureAlreadyOpen = errors.New("capture file is already open; save and stop it first")
	errCaptureStorageLow  = errors.New("capture storage is below the configured free-space limit")
)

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
		path = nextCapturePathForInterface(activeCaptureInterface)
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create capture directory: %w", err)
		}
	}
	if err := captureStorageAllowsWrite(path); err != nil {
		return err
	}
	writer, err := NewPcapNGWriterWithLinkType(path, linkType)
	if err != nil {
		return err
	}
	pcapWriter = writer
	capturePath = path
	captureLinkType = linkType
	captureFilePackets = 0
	captureWriteFailed.Store(false)
	atomic.StoreUint64(&packetsWritten, 0)
	vendorIndex.BeginCaptureFile(path)
	beginCaptureGPSTrackLocked(path)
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
	captureFilePackets = 0
	closeErr := writer.Close()
	if closeErr != nil && !captureWriteFailed.Load() {
		noteCaptureWriteError()
	}
	gpsErr := closeCaptureGPSTrackLocked()
	closeErr = errors.Join(closeErr, gpsErr)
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

// writeCapturePacketLocked writes one frame and rolls to a new PCAPNG file
// before the configured per-file size limit would be exceeded. The caller
// must hold frameMu for writing.
func writeCapturePacketLocked(frame []byte) error {
	if pcapWriter == nil {
		return fmt.Errorf("capture file is not open")
	}
	if captureStorageLow.Load() {
		captureRunning.Store(false)
		return errCaptureStorageLow
	}
	maxBytes := captureMaxFileBytes.Load()
	packetBlockBytes := int64(32 + ((len(frame) + 3) &^ 3))
	if maxBytes > 0 && captureFilePackets > 0 && pcapWriter.Size()+packetBlockBytes > maxBytes {
		if err := rotateCaptureFileLocked(); err != nil {
			captureRunning.Store(false)
			return fmt.Errorf("rotate capture file: %w", err)
		}
	}
	if captureStorageLow.Load() {
		captureRunning.Store(false)
		return errCaptureStorageLow
	}
	packetTime := time.Now()
	if err := pcapWriter.WritePacket(packetTime, frame); err != nil {
		return err
	}
	captureFilePackets++
	atomic.AddUint64(&packetsWritten, 1)
	return nil
}

// rotateCaptureFileLocked starts the next segment without changing the
// running state or resetting the session packet count.
func rotateCaptureFileLocked() error {
	if pcapWriter == nil {
		return fmt.Errorf("capture file is not open")
	}
	dir := filepath.Dir(capturePath)
	path := nextCapturePathInDirForInterface(dir, activeCaptureInterface, time.Now())
	if err := captureStorageAllowsWrite(path); err != nil {
		if captureStorageLow.Load() {
			return fmt.Errorf("%w: %v", errCaptureStorageLow, err)
		}
		return err
	}
	newWriter, err := NewPcapNGWriterWithLinkType(path, captureLinkType)
	if err != nil {
		return err
	}
	oldWriter := pcapWriter
	if err := oldWriter.Close(); err != nil {
		_ = newWriter.Close()
		_ = os.Remove(path)
		_ = closeCaptureGPSTrackLocked()
		pcapWriter = nil
		vendorIndex.Flush()
		return err
	}
	gpsCloseErr := closeCaptureGPSTrackLocked()
	vendorIndex.Flush()
	pcapWriter = newWriter
	capturePath = path
	captureFilePackets = 0
	vendorIndex.BeginCaptureFile(path)
	beginCaptureGPSTrackLocked(path)
	if gpsCloseErr != nil {
		fmt.Fprintf(os.Stderr, "GPS sidecar close during rollover: %v\n", gpsCloseErr)
	}
	captureRollovers.Add(1)
	return nil
}

// flushCapture periodically commits buffered pcapng blocks. A power
// cut can still lose the last interval, but not the entire session.
func flushCapture() error {
	frameMu.Lock()
	defer frameMu.Unlock()
	if pcapWriter == nil {
		return nil
	}
	if err := pcapWriter.Flush(); err != nil {
		// A failed fsync is just as serious as a failed buffered packet write.
		if !captureWriteFailed.Load() {
			noteCaptureWriteError()
		}
		return fmt.Errorf("flush capture %s: %w", capturePath, err)
	}
	if captureRunning.Load() {
		if err := appendCaptureGPSFixLocked(time.Now()); err != nil {
			// GPS metadata is best-effort; do not interrupt a valid packet capture.
			fmt.Fprintf(os.Stderr, "GPS sidecar write: %v\n", err)
		}
	}
	return syncCaptureGPSTrackLocked()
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
	return nextCapturePathInDirForInterface(storage.PcapDir, iface, started)
}

func nextCapturePathInDirForInterface(dir, iface string, started time.Time) string {
	if dir == "" {
		dir = "."
	}
	base := started.Format("060102_1504")
	if safeIface := sanitizeCaptureInterfaceName(iface); safeIface != "" {
		base += "_" + safeIface
	}
	candidate := filepath.Join(dir, base+".pcapng")
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			// Reserve the entire pair when an older GPS track survives its capture.
			if _, trackErr := os.Lstat(candidate + ".gps.jsonl"); trackErr != nil {
				return candidate
			}
		} else if err != nil {
			return candidate
		}
		candidate = filepath.Join(dir, fmt.Sprintf("%s_%02d.pcapng", base, suffix))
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
