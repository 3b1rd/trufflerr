// oui.go
//
// OUI (Organizationally Unique Identifier) to vendor-name lookup.
// The embedded table is generated from Wireshark's manuf database and
// contains MA-L (/24) assignments. Refresh it from the repository root
// with `go run ./tools/fetch_oui`; the generator deliberately skips
// smaller MA-M (/28) and MA-S (/36) allocations because this lookup is
// keyed by the first three MAC-address bytes.
//
// Locally administered/randomized MAC addresses are not assigned an
// IEEE OUI and therefore intentionally do not resolve to a vendor.
package storage

import (
	_ "embed"
	"strings"
)

//go:embed oui_data.tsv
var ouiDataTSV string

// ouiTable maps the 3-byte OUI (as a [3]byte, i.e. the top half of a
// BSSID/MAC) to a vendor name. Built once at startup from
// ouiDataTSV.
var ouiTable map[[3]byte]string

func init() {
	ouiTable = make(map[[3]byte]string)
	for _, line := range strings.Split(ouiDataTSV, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		oui, ok := parseOUIHex(parts[0])
		if !ok {
			continue
		}
		vendor := strings.TrimSpace(parts[1])
		if vendor == "" {
			continue
		}
		ouiTable[oui] = vendor
	}
}

// parseOUIHex parses a 6-hex-digit OUI like "B827EB" (case
// insensitive, no separators — this is the format tools/fetch_oui
// writes) into its 3 bytes.
func parseOUIHex(s string) ([3]byte, bool) {
	var out [3]byte
	if len(s) != 6 {
		return out, false
	}
	for i := 0; i < 3; i++ {
		hi, ok1 := hexNibble(s[i*2])
		lo, ok2 := hexNibble(s[i*2+1])
		if !ok1 || !ok2 {
			return out, false
		}
		out[i] = hi<<4 | lo
	}
	return out, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// IsLocallyAdministered reports whether mac has the locally-
// administered bit set (bit 1 of the first octet), which marks a
// randomized/private address that was never assigned an OUI by IEEE
// in the first place. Lookup() checks this itself, but it's exported
// so callers (e.g. the future SQLite index) can distinguish "no
// match in our table" from "this address was never going to match
// anything" when deciding whether to re-check after a table update.
func IsLocallyAdministered(mac [6]byte) bool {
	return mac[0]&0x02 != 0
}

// LookupVendor returns the vendor name for mac's OUI, if we have one.
// It deliberately does not fall back to anything approximate (no
// prefix-distance matching, no guessing) — ok is false for both "not
// in our table" and "locally administered, never had a vendor OUI".
func LookupVendor(mac [6]byte) (vendor string, ok bool) {
	if IsLocallyAdministered(mac) {
		return "", false
	}
	v, found := ouiTable[[3]byte{mac[0], mac[1], mac[2]}]
	return v, found
}

// SanitizeVendorDirName turns a vendor string from the table into
// something safe to use as a filesystem directory component: letters
// (any case), digits, and underscores only, consecutive separators
// collapsed to one underscore, no leading/trailing underscore. This
// is the groundwork for the per-vendor pcap folders from the
// original idea; nothing calls it yet since the storage layer that
// would use it hasn't been built.
func SanitizeVendorDirName(vendor string) string {
	var b strings.Builder
	lastWasSep := true // true so we never start with a separator
	for _, r := range vendor {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			lastWasSep = false
			continue
		}
		if !lastWasSep {
			b.WriteByte('_')
			lastWasSep = true
		}
	}
	return strings.Trim(b.String(), "_")
}
