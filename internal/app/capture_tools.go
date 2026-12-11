package app

import (
	"encoding/binary"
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
	Path    string
	Name    string
	Size    int64
	ModTime time.Time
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
			files = append(files, captureFileEntry{
				Path: path, Name: location.prefix + entry.Name(),
				Size: info.Size(), ModTime: info.ModTime(),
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
	return dst, nil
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
	if err := storage.RemoveCaptureFromVendorIndexes(deletedPath); err != nil {
		log.Printf("clean vendor indexes for %s: %v", deletedPath, err)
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

// summarizeCapture scans pcapng Enhanced Packet Blocks. It reads no payload
// beyond the packet bytes stored in each block and is used only when a file
// is explicitly opened from the LCD menu.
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
	linkTypes := make(map[uint32]uint16)
	nextInterfaceID := uint32(0)
	for {
		var header [8]byte
		_, err := io.ReadFull(f, header[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return summary, fmt.Errorf("read pcapng block header: %w", err)
		}
		blockType := binary.LittleEndian.Uint32(header[:4])
		blockLen := binary.LittleEndian.Uint32(header[4:8])
		if blockLen < 12 || blockLen > 64*1024*1024 {
			return summary, fmt.Errorf("invalid pcapng block length %d", blockLen)
		}
		rest := make([]byte, int(blockLen)-8)
		if _, err := io.ReadFull(f, rest); err != nil {
			return summary, fmt.Errorf("read pcapng block: %w", err)
		}
		if binary.LittleEndian.Uint32(rest[len(rest)-4:]) != blockLen {
			return summary, fmt.Errorf("pcapng block length trailer mismatch")
		}
		body := rest[:len(rest)-4]
		if blockType == blockTypeIDB {
			if len(body) < 8 {
				return summary, fmt.Errorf("short interface description block")
			}
			linkTypes[nextInterfaceID] = binary.LittleEndian.Uint16(body[0:2])
			nextInterfaceID++
			continue
		}
		if blockType != blockTypeEPB {
			continue
		}
		if len(body) < 20 {
			return summary, fmt.Errorf("short enhanced packet block")
		}
		capLen := int(binary.LittleEndian.Uint32(body[12:16]))
		if capLen < 0 || capLen > len(body)-20 {
			return summary, fmt.Errorf("invalid captured packet length %d", capLen)
		}
		frame := body[20 : 20+capLen]
		interfaceID := binary.LittleEndian.Uint32(body[0:4])
		linkType := linkTypes[interfaceID]
		summary.Packets++
		switch linkType {
		case linkTypeIEEE80211Radiotap:
			if len(frame) >= 8 && frame[0] == 0 {
				rtLen := int(binary.LittleEndian.Uint16(frame[2:4]))
				if rtLen >= 8 && rtLen <= len(frame) {
					rssi, hasRSSI := extractRSSI(frame[:rtLen])
					summary.Latest = decodePacketInfo(frame, rtLen, rssi, hasRSSI, 0)
					summary.HasLast = true
				}
			}
		case linkTypeEthernet:
			if len(frame) >= 14 {
				summary.Latest = decodeEthernetPacketInfo(frame)
				summary.HasLast = true
			}
		}
	}
	return summary, nil
}
