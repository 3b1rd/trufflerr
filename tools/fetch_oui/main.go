// fetch_oui.go — standalone generator, NOT part of the trufflerr
// binary (separate package/build, run with `go run`, not built into
// the ARM cross-compile).
//
// Run this on a machine with normal internet access (your Fedora
// box — not the Pi, and not any sandboxed environment that can't
// reach the open web) to regenerate internal/storage/oui_data.tsv from Wireshark's
// manuf database, which is a curated, actively-maintained OUI→vendor
// mapping pulled from the IEEE registry:
//
//	go run ./tools/fetch_oui
//
// This writes internal/storage/oui_data.tsv, replacing the checked-in
// manufacturer table. Then rebuild trufflerr as usual.
//
// WHAT IT KEEPS: only pure /24 (MA-L) assignments — lines in manuf
// whose prefix has no "/" suffix, i.e. a plain 6-hex-digit OUI. Lines
// like "B827EB/28	Raspberry Pi f..." (do exist in the real file —
// IEEE sub-delegates MA-M and MA-S blocks smaller than /24) are
// skipped: oui.go's lookup is keyed on the 3-byte OUI alone, and
// mixing in sub-/24 entries at that granularity would make the table
// claim a vendor for addresses IEEE assigned to someone else. See
// oui.go's header comment for why that distinction matters here.
//
// WHAT IT KEEPS, continued: manuf lines are tab-separated
// "<prefix>\t<short name>\t<long name>"; this writes the short name
// (second column), since that's what's readable as a directory name
// (e.g. "Raspberry") without SanitizeVendorDirName having to do much
// work. Comment lines (starting with '#') and blank lines are
// skipped on the way in and don't appear on the way out.
package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const manufURL = "https://www.wireshark.org/download/automated/data/manuf"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fetch_oui:", err)
		os.Exit(1)
	}
}

func run() error {
	fmt.Println("fetching", manufURL, "...")
	resp, err := http.Get(manufURL)
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch: unexpected status %s", resp.Status)
	}

	entries := make(map[string]string) // OUI hex -> short vendor name
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 {
			continue
		}
		prefix := strings.TrimSpace(cols[0])
		shortName := strings.TrimSpace(cols[1])
		if shortName == "" {
			continue
		}
		oui, ok := normalizeMAL(prefix)
		if !ok {
			continue // not a plain /24 OUI (has a /nn suffix, or malformed) — skip, see header
		}
		entries[oui] = shortName
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read manuf: %w", err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("parsed zero /24 entries — manuf format may have changed, check normalizeMAL")
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	outPath := filepath.Join("internal", "storage", "oui_data.tsv")
	if _, err := os.Stat(filepath.Dir(outPath)); err != nil {
		// Also support running the tool from its own directory.
		outPath = filepath.Join("..", "..", "internal", "storage", "oui_data.tsv")
	}

	f, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("create %s: %w", outPath, err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# oui_data.tsv — regenerated from %s\n", manufURL)
	fmt.Fprintf(w, "# %d /24 (MA-L) entries. Regenerate with: go run ./tools/fetch_oui\n", len(keys))
	for _, k := range keys {
		if _, err := io.WriteString(w, k+"\t"+entries[k]+"\n"); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d entries)\n", outPath, len(keys))
	return nil
}

// normalizeMAL accepts a manuf prefix column and returns its 6-hex-
// digit OUI with ok=true only for a plain /24 assignment. manuf
// writes /24 prefixes as colon-separated hex ("B8:27:EB") with no
// "/bits" suffix; anything with a "/" (sub-/24 blocks) or that isn't
// exactly 3 colon-separated hex octets is rejected.
func normalizeMAL(prefix string) (string, bool) {
	if strings.Contains(prefix, "/") {
		return "", false
	}
	octets := strings.Split(prefix, ":")
	if len(octets) != 3 {
		return "", false
	}
	var b strings.Builder
	for _, o := range octets {
		if len(o) != 2 {
			return "", false
		}
		for _, c := range o {
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return "", false
			}
		}
		b.WriteString(strings.ToUpper(o))
	}
	return b.String(), true
}
