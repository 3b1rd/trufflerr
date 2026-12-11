// storage.go
//
// On-disk layout and vendor-index bookkeeping.
//
// LAYOUT
//
//	./pcapng/<timestamp>.pcapng   — the actual capture files,
//	                                           one per capture session. This is the
//	                                           only place real pcapng
//	                                           data lives.
//	./by-vendor/<Vendor>/index.txt          — one line per pcapng file
//	                                           (in ./pcapng/) that has
//	                                           at least one beacon or
//	                                           handshake from that
//	                                           vendor, as
//	                                           "<filename>\t<size-bytes>".
//
// This is deliberately NOT "copy or symlink the pcap into every
// matching vendor folder" — with one capture file typically holding
// many vendors' traffic at once, that would mean the same multi-
// hundred-MB file duplicated (or at best hardlinked, which doesn't
// survive different filesystems/SD-card copy tools) across dozens of
// folders. An index line costs a few bytes and points back at the
// one real copy in pcapng/.
//
// The "size-bytes" column is the capture file's size *at the moment
// the index was last written for that vendor*, not a live figure —
// see updateVendorIndex's doc comment for when that happens. It's a
// rough "how much is in here" signal for browsing by vendor, not an
// exact accounting.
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

// EnsureStorageDirs creates the two top-level directories if they
// don't already exist. Called once from main before anything opens
// files.
func EnsureStorageDirs() error {
	if err := os.MkdirAll(PcapDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", PcapDir, err)
	}
	if err := os.MkdirAll(VendorRootDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", VendorRootDir, err)
	}
	return nil
}

// vendorIndexTracker remembers, for the current run, which vendors
// have already had an index entry written for the current capture
// file, so the hot path (one call per captured beacon/handshake)
// only touches disk the first time a vendor is seen — not on every
// single frame from an AP we already know about. touchedVendors is
// then walked once more when the file is saved (see VendorIndex.Flush)
// to write each entry's final file size.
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

// NoteVendorSighting is called from the capture path (parse80211 for
// beacons, recordHandshakeMsg for EAPOL) whenever a frame's BSSID
// resolves to a known vendor. It writes the index entry immediately
// the first time this vendor is seen in this run; after that it's a
// no-op (map lookup only) until VendorIndex.Flush runs when the file is saved or the process exits.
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
		// Non-fatal: the capture itself (the thing that actually
		// matters) doesn't depend on this bookkeeping succeeding.
		fmt.Fprintf(os.Stderr, "vendor index update for %q failed: %v\n", vendor, err)
	}
}

// Flush rewrites the index entry for every vendor seen in the current
// file, picking up the final size. Call this after closing the pcapng
// writer.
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

// updateVendorIndex upserts one line in
// by-vendor/<sanitized vendor>/index.txt for filepath.Base(pcapPath):
// stats pcapPath for its current size, reads whatever index.txt
// already has (so entries for *other* pcap files, from earlier runs,
// are preserved), replaces or adds this file's line, and rewrites
// the whole index sorted by filename for a stable diff/read order.
func updateVendorIndex(vendor, pcapPath string) error {
	info, err := os.Stat(pcapPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", pcapPath, err)
	}
	size := info.Size()
	name := filepath.Base(pcapPath)

	dirName := SanitizeVendorDirName(vendor)
	if dirName == "" {
		dirName = "unknown"
	}
	dir := filepath.Join(VendorRootDir, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	indexPath := filepath.Join(dir, "index.txt")

	entries, err := readIndexFile(indexPath)
	if err != nil {
		return err
	}
	entries[name] = size

	return writeIndexFile(indexPath, entries)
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
			continue // malformed line from a hand-edit or an older format; drop it rather than fail the whole read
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
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)

	// Write to a temp file and rename over the original so a crash
	// or power loss mid-write (very possible on an SD-card device
	// that gets unplugged) can't leave index.txt half-written.
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# pcap filename (in ../../%s/)\tsize in bytes, as of last update\n", PcapDir)
	for _, n := range names {
		fmt.Fprintf(w, "%s\t%d\n", n, entries[n])
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}
