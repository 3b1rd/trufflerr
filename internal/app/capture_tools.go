package app

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"trufflerr/internal/storage"
)

type captureFileEntry struct {
	Path          string
	Name          string
	Size          int64
	ModTime       time.Time
	HasGPSSidecar bool
}

type captureSummary struct {
	Packets uint64
	Bytes   int64
	Latest  PacketInfo
	HasLast bool
}

func recentCaptureFiles(limit int) []captureFileEntry {
	activePath := ""
	if captureFileOpen() {
		activePath = currentCapturePath()
	}
	locations := []struct {
		dir    string
		prefix string
	}{
		{dir: storage.PcapDir},
		{dir: filepath.Join(storage.PcapDir, "exports"), prefix: "EXP "},
	}
	files := make([]captureFileEntry, 0)
	for _, location := range locations {
		entries, err := os.ReadDir(location.dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || strings.ToLower(filepath.Ext(entry.Name())) != ".pcapng" {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			path := filepath.Join(location.dir, entry.Name())
			if activePath != "" && filepath.Clean(path) == filepath.Clean(activePath) {
				continue // inspect only finalized files, never a live writer
			}
			fileSize := info.Size()
			hasGPSSidecar := false
			if gpsInfo, gpsErr := os.Lstat(path + ".gps.jsonl"); gpsErr == nil && gpsInfo.Mode().IsRegular() {
				fileSize += gpsInfo.Size()
				hasGPSSidecar = true
			}
			files = append(files, captureFileEntry{
				Path: path, Name: location.prefix + entry.Name(),
				Size: fileSize, ModTime: info.ModTime(), HasGPSSidecar: hasGPSSidecar,
			})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime.After(files[j].ModTime) })
	if limit > 0 && len(files) > limit {
		files = files[:limit]
	}
	return files
}

// exportCurrentCapture copies the last closed capture into an exports folder.
// This is the joystick-friendly Save As action: filenames stay timestamped,
// since the device has no text-entry keyboard.
func exportCurrentCapture() (string, error) {
	if captureFileOpen() {
		return "", fmt.Errorf("save and stop the capture first")
	}
	src := currentCapturePath()
	if src == "" {
		return "", fmt.Errorf("no capture to export")
	}
	if _, err := os.Stat(src); err != nil {
		return "", fmt.Errorf("capture is unavailable: %w", err)
	}
	dir := filepath.Join(storage.PcapDir, "exports")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create export directory: %w", err)
	}
	base := filepath.Base(src)
	dst := filepath.Join(dir, base)
	for suffix := 1; ; suffix++ {
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			break
		}
		ext := filepath.Ext(base)
		name := strings.TrimSuffix(base, ext)
		dst = filepath.Join(dir, fmt.Sprintf("%s_copy_%02d%s", name, suffix, ext))
		if suffix > 999 {
			return "", fmt.Errorf("too many export copies")
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Sync()
	}
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return "", closeErr
	}
	// Copy the optional GPS track sidecar alongside its PCAPNG session.
	gpsSrc := src + ".gps.jsonl"
	if _, statErr := os.Stat(gpsSrc); statErr == nil {
		gpsDst := dst + ".gps.jsonl"
		if err := copyRegularFile(gpsSrc, gpsDst); err != nil {
			_ = os.Remove(dst)
			_ = os.Remove(gpsDst)
			return "", fmt.Errorf("copy GPS sidecar: %w", err)
		}
	}
	return dst, nil
}

func copyRegularFile(source, destination string) error {
	lstat, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !lstat.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", source)
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", source)
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	if copyErr == nil {
		copyErr = out.Sync()
	}
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return nil
}

func clearCurrentCapture() error {
	if captureFileOpen() {
		return fmt.Errorf("save and stop the capture first")
	}
	frameMu.Lock()
	defer frameMu.Unlock()
	if pcapWriter != nil {
		return fmt.Errorf("save and stop the capture first")
	}
	if capturePath == "" {
		return fmt.Errorf("no current capture")
	}
	deletedPath := capturePath
	if err := os.Remove(deletedPath); err != nil {
		return err
	}
	if err := os.Remove(deletedPath + ".gps.jsonl"); err != nil && !os.IsNotExist(err) {
		log.Printf("remove GPS sidecar for %s: %v", deletedPath, err)
	}
	if err := storage.RemoveCaptureFromVendorIndexes(deletedPath); err != nil {
		log.Printf("clean vendor indexes for %s: %v", deletedPath, err)
	}
	if globalIndexDB != nil {
		if err := globalIndexDB.DeleteGPSObservationsForCapture(deletedPath); err != nil {
			log.Printf("clean GPS observations for %s: %v", deletedPath, err)
		}
	}
	capturePath = ""
	atomicStorePacketsZero()
	resetPacketLedger()
	resetNetworkOverview()
	return nil
}

func atomicStorePacketsZero() {
	// closeCaptureFile has already taken the exclusive frame lock, so no
	// packet writer can update this counter while the current file is cleared.
	atomic.StoreUint64(&packetsWritten, 0)
}

// summarizeCapture returns packet count, size and the last decodable packet.
// It shares the streaming reader with the full analysis, so there is exactly
// one PCAPNG parser for reading.
func summarizeCapture(path string) (captureSummary, error) {
	var summary captureSummary
	f, err := os.Open(path)
	if err != nil {
		return summary, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return summary, err
	}
	summary.Bytes = info.Size()
	reader := newPcapngReader(f)
	for {
		pkt, err := reader.Next()
		if err == io.EOF {
			return summary, nil
		}
		if err != nil {
			return summary, err
		}
		summary.Packets++
		switch pkt.LinkType {
		case linkTypeIEEE80211Radiotap:
			if p, ok := (frameDecoder{}).decodeWiFi(pkt.Data, 0, pkt.Time); ok {
				summary.Latest, summary.HasLast = p, true
			}
		case linkTypeEthernet:
			if len(pkt.Data) >= 14 {
				summary.Latest, summary.HasLast = decodeEthernetPacketInfo(pkt.Data), true
			}
		}
	}
}
