// storage.go
//
// On-disk layout and vendor-index bookkeeping.
//
// LAYOUT
//
//	./pcapng/<timestamp>.pcapng   — the actual capture files, one per session.
//	./by-vendor/<Vendor>.conf     — a flat text index of capture files that
//	                                contain at least one beacon or handshake
//	                                from that vendor. Each data line is
//	                                "<filename>\t<size-bytes>".
//
// The vendor files are indexes, not copies of captures. A single PCAPNG can
// contain traffic from many vendors, so storing its filename and size in each
// vendor's .conf file avoids duplicating large capture files.
package storage

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	PcapDir       = "pcapng"
	VendorRootDir = "by-vendor"
)

// VendorCaptureEntry is one capture reference stored in a vendor .conf file.
type VendorCaptureEntry struct {
	Filename string
	Size     int64
}

// ListVendorConfigFiles returns the names of flat vendor .conf files in
// alphabetical order. Directories, symlinks and unrelated files are ignored.
func ListVendorConfigFiles() ([]string, error) {
	items, err := os.ReadDir(VendorRootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", VendorRootDir, err)
	}

	names := make([]string, 0, len(items))
	for _, item := range items {
		if item.IsDir() || !strings.EqualFold(filepath.Ext(item.Name()), ".conf") {
			continue
		}
		info, err := item.Info()
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		names = append(names, item.Name())
	}
	sort.Strings(names)
	return names, nil
}

// ReadVendorConfig returns the capture references in a flat vendor .conf
// file. The filename must be a plain .conf basename inside VendorRootDir.
func ReadVendorConfig(name string) ([]VendorCaptureEntry, error) {
	if name == "" || filepath.Base(name) != name || !strings.EqualFold(filepath.Ext(name), ".conf") {
		return nil, fmt.Errorf("invalid vendor config name %q", name)
	}
	path := filepath.Join(VendorRootDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat vendor config %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("vendor config %s is not a regular file", name)
	}
	entries, err := readIndexFile(path)
	if err != nil {
		return nil, err
	}

	filenames := make([]string, 0, len(entries))
	for filename := range entries {
		filenames = append(filenames, filename)
	}
	sort.Strings(filenames)

	result := make([]VendorCaptureEntry, 0, len(filenames))
	for _, filename := range filenames {
		result = append(result, VendorCaptureEntry{Filename: filename, Size: entries[filename]})
	}
	return result, nil
}

// EnsureStorageDirs creates the top-level storage directories and migrates
// the old by-vendor/<Vendor>/index.txt layout to flat by-vendor/<Vendor>.conf
// files. Migration is safe to repeat and leaves unknown files untouched.
func EnsureStorageDirs() error {
	if err := os.MkdirAll(PcapDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", PcapDir, err)
	}
	if err := os.MkdirAll(VendorRootDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", VendorRootDir, err)
	}
	if err := migrateLegacyVendorIndexes(); err != nil {
		return fmt.Errorf("migrate vendor indexes: %w", err)
	}
	return nil
}

// vendorIndexTracker remembers, for the current run, which vendors have
// already had an index entry written for the current capture file, so the
// capture hot path only touches disk the first time a vendor is seen.
type VendorIndex struct {
	mu              sync.Mutex
	touchedVendors  map[string]bool
	currentPcapPath string
}

// BeginCaptureFile resets per-file vendor bookkeeping and points new
// sightings at the newly opened pcapng file. The previous file must be
// flushed before this is called.
func NewVendorIndex() *VendorIndex { return &VendorIndex{touchedVendors: map[string]bool{}} }

func (t *VendorIndex) BeginCaptureFile(path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.currentPcapPath = path
	t.touchedVendors = make(map[string]bool)
}

// NoteVendorSighting is called from the capture path whenever a frame's BSSID
// resolves to a known vendor. It writes the entry immediately on first sight;
// VendorIndex.Flush updates it with the final capture-file size on close.
func (t *VendorIndex) NoteVendorSighting(vendor string) {
	t.mu.Lock()
	alreadySeen := t.touchedVendors[vendor]
	t.touchedVendors[vendor] = true
	pcapPath := t.currentPcapPath
	t.mu.Unlock()

	if alreadySeen || pcapPath == "" {
		return
	}
	if err := updateVendorIndex(vendor, pcapPath); err != nil {
		// Non-fatal: the capture itself does not depend on this bookkeeping.
		fmt.Fprintf(os.Stderr, "vendor index update for %q failed: %v\n", vendor, err)
	}
}

// Flush rewrites the index entry for every vendor seen in the current file,
// picking up the final size. Call this after closing the pcapng writer.
func (t *VendorIndex) Flush() {
	t.mu.Lock()
	vendors := make([]string, 0, len(t.touchedVendors))
	for v := range t.touchedVendors {
		vendors = append(vendors, v)
	}
	pcapPath := t.currentPcapPath
	t.mu.Unlock()

	if pcapPath == "" {
		return
	}
	for _, v := range vendors {
		if err := updateVendorIndex(v, pcapPath); err != nil {
			fmt.Fprintf(os.Stderr, "vendor index flush for %q failed: %v\n", v, err)
		}
	}
}

// vendorConfigPath returns the flat .conf filename for a vendor. Vendor
// names originate from the embedded OUI table, but are still sanitized before
// being used as path components.
func vendorConfigPath(vendor string) string {
	name := SanitizeVendorFileName(vendor)
	if name == "" {
		name = "unknown"
	}
	return filepath.Join(VendorRootDir, name+".conf")
}

// updateVendorIndex upserts one line in by-vendor/<sanitized vendor>.conf for
// filepath.Base(pcapPath), preserving references to other capture files.
func updateVendorIndex(vendor, pcapPath string) error {
	if err := os.MkdirAll(VendorRootDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", VendorRootDir, err)
	}
	info, err := os.Stat(pcapPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", pcapPath, err)
	}

	configPath := vendorConfigPath(vendor)
	entries, err := readIndexFile(configPath)
	if err != nil {
		return err
	}
	entries[filepath.Base(pcapPath)] = info.Size()
	return writeIndexFile(configPath, entries)
}

// migrateLegacyVendorIndexes folds legacy by-vendor/<Vendor>/index.txt files
// into by-vendor/<Vendor>.conf. Existing flat entries win on filename
// conflicts because they may have been updated more recently.
func migrateLegacyVendorIndexes() error {
	items, err := os.ReadDir(VendorRootDir)
	if err != nil {
		return err
	}
	for _, item := range items {
		if !item.IsDir() {
			continue
		}

		legacyDir := filepath.Join(VendorRootDir, item.Name())
		legacyPath := filepath.Join(legacyDir, "index.txt")
		legacyEntries, err := readIndexFile(legacyPath)
		if err != nil {
			return err
		}
		if len(legacyEntries) > 0 {
			flatPath := filepath.Join(VendorRootDir, item.Name()+".conf")
			flatEntries, err := readIndexFile(flatPath)
			if err != nil {
				return err
			}
			for filename, size := range legacyEntries {
				if _, exists := flatEntries[filename]; !exists {
					flatEntries[filename] = size
				}
			}
			if err := writeIndexFile(flatPath, flatEntries); err != nil {
				return err
			}
		}

		// Only remove the known legacy index, then the directory if empty.
		// Any unrelated files in the directory are deliberately preserved.
		if err := os.Remove(legacyPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove legacy index %s: %w", legacyPath, err)
		}
		_ = os.Remove(legacyDir)
	}
	return nil
}

func readIndexFile(path string) (map[string]int64, error) {
	entries := map[string]int64{}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return entries, nil
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.SplitN(line, "\t", 2)
		if len(cols) != 2 {
			continue
		}
		size, err := strconv.ParseInt(strings.TrimSpace(cols[1]), 10, 64)
		if err != nil {
			continue // Skip malformed entries without losing the remaining index.
		}
		entries[cols[0]] = size
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return entries, nil
}

func writeIndexFile(path string, entries map[string]int64) error {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	// Atomic replacement protects the config if power is lost mid-write.
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# PCAPNG filename in ./%s/\tsize in bytes at last update\n", PcapDir)
	for _, name := range names {
		fmt.Fprintf(w, "%s\t%d\n", name, entries[name])
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}

// RemoveCaptureFromVendorIndexes removes a deleted PCAPNG filename from every
// flat vendor .conf file. Legacy per-vendor directories are migrated first.
func RemoveCaptureFromVendorIndexes(pcapPath string) error {
	if err := migrateLegacyVendorIndexes(); err != nil {
		return err
	}
	items, err := os.ReadDir(VendorRootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	filename := filepath.Base(pcapPath)
	for _, item := range items {
		if item.IsDir() || !strings.EqualFold(filepath.Ext(item.Name()), ".conf") {
			continue
		}
		configPath := filepath.Join(VendorRootDir, item.Name())
		entries, err := readIndexFile(configPath)
		if err != nil {
			return err
		}
		if _, exists := entries[filename]; !exists {
			continue
		}
		delete(entries, filename)
		if len(entries) == 0 {
			if err := os.Remove(configPath); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		if err := writeIndexFile(configPath, entries); err != nil {
			return err
		}
	}
	return nil
}
