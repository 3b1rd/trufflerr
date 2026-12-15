package app

import (
	"testing"
	"time"
)

// menuWalk visits every row of the menu tree, opening dynamic folders.
func menuWalk(items []*menuItem, path string, visit func(path string, it *menuItem)) {
	for _, it := range items {
		visit(path, it)
		children := it.children
		if it.childrenFn != nil {
			children = it.childrenFn()
		}
		if len(children) > 0 {
			menuWalk(children, path+"/"+it.label, visit)
		}
	}
}

// The footer shares one line between the hint and the K1 label. The longest
// K1 text is "K1:pause", so every hint must fit what is left or it gets cut
// with an ellipsis on the device.
func TestEveryFooterHintFitsTheFooter(t *testing.T) {
	u, _ := testUI(t)
	room := screenGlyphs - len("K1:pause") - 1
	check := func(path string, it *menuItem) {
		if n := len([]rune(it.hint)); n > room {
			t.Errorf("%s/%s: hint %q is %d characters, the footer fits %d", path, it.label, it.hint, n, room)
		}
	}
	menuWalk(u.items, "HOME", check)
	u.showDiagnostics()
	menuWalk(u.items, "DIAGNOSTICS", check)
}

// Every feature has exactly one home; the entries that used to be repeated
// must not come back.
func TestRemovedDuplicateEntriesStayRemoved(t *testing.T) {
	u, _ := testUI(t)
	counts := map[string]int{}
	menuWalk(u.items, "HOME", func(_ string, it *menuItem) { counts[it.label]++ })
	for _, label := range []string{"Overview", "Matched", "Latest Packet", "Packet List", "Packets saved"} {
		if counts[label] != 0 {
			t.Errorf("%q should no longer be in the menu (found %d)", label, counts[label])
		}
	}
	for _, label := range []string{"Wi-Fi APs", "Live packets", "Session stats", "Devices", "Connections"} {
		if counts[label] != 1 {
			t.Errorf("%q should appear exactly once, found %d", label, counts[label])
		}
	}
}

// Rows that mean different things must not look the same. Within one page
// only a few rows may repeat a glyph, and then only for the same meaning.
func TestSiblingRowsHaveDistinctIcons(t *testing.T) {
	u, _ := testUI(t)
	shared := map[string]bool{ // same meaning on purpose
		"Disk used": true, "Free disk": true, // storage
		"Interface filter": true, "Protocol": true, // filters
		"Drop RTS": true, "Drop CTS": true,
		"Lat DD": true, "Lon DD": true, "Lat DDM": true, "Lat DMS": true,
		"Lon DDM": true, "Lon DMS": true, "Altitude m": true, "Altitude ft": true,
		"USB link": true, "Device": true, "Speed km/h": true, "Speed mph": true,
	}
	var walk func(path string, items []*menuItem)
	walk = func(path string, items []*menuItem) {
		seen := map[*icon]string{}
		for _, it := range items {
			if it.icon == nil {
				continue
			}
			ic := it.icon()
			if other, dup := seen[ic]; dup && !shared[it.label] && !shared[other] && it.label != "Back" {
				t.Errorf("%s: rows %q and %q share an icon", path, other, it.label)
			}
			seen[ic] = it.label
			children := it.children
			// Exercise the newly dynamic GPS page without eagerly expanding
			// unrelated file browsers whose rows intentionally reuse file icons.
			if it.label == "GPS" && it.childrenFn != nil {
				children = it.childrenFn()
			}
			if len(children) > 0 {
				walk(path+"/"+it.label, children)
			}
		}
	}
	walk("HOME", u.items)
}

func TestWiFiSortChangesTheOpenListImmediately(t *testing.T) {
	liveAPs.Reset()
	t.Cleanup(liveAPs.Reset)
	now := time.Now()
	// Zulu is the strongest signal, Alpha sorts first by name.
	liveAPs.ObserveBeacon(testBeacon([6]byte{0xaa, 0xbb, 0xcc, 0, 0, 1}, 0, testIE(0, []byte("Zulu")...)), -40, 2412, 0, now)
	liveAPs.ObserveBeacon(testBeacon([6]byte{0xaa, 0xbb, 0xcc, 0, 0, 2}, 0, testIE(0, []byte("Alpha")...)), -70, 2412, 0, now)

	u, _ := testUI(t)
	openFolder(t, u, "Analyzer", "Wi-Fi APs")
	apRows := func() []string {
		var out []string
		for _, it := range u.items {
			if it.label == "Zulu" || it.label == "Alpha" {
				out = append(out, it.label)
			}
		}
		return out
	}
	if got := apRows(); len(got) != 2 || got[0] != "Zulu" {
		t.Fatalf("SIGNAL order = %v, want Zulu first", got)
	}
	selectMenuItemByLabel(t, u, "Sort")
	u.handle(btnRight) // SIGNAL -> NAME
	if got := apRows(); len(got) != 2 || got[0] != "Alpha" {
		t.Fatalf("NAME order after one press = %v, want Alpha first without re-opening", got)
	}
	if u.items[u.sel].label != "Sort" {
		t.Fatalf("selection moved to %q after sorting", u.items[u.sel].label)
	}
	u.handle(btnLeft) // adjustable: LEFT edits the sort back to SIGNAL
	if got := apRows(); got[0] != "Zulu" {
		t.Fatalf("SIGNAL order after LEFT = %v, want Zulu first", got)
	}
}

func TestStaleConfirmationIsDisarmedWhenLeavingThePage(t *testing.T) {
	u, _ := testUI(t)
	ran := 0
	armed := u.confirmItem(iconExit, "Test", func() { ran++ })
	armed.do(actPress) // armed, not yet run
	u.items = []*menuItem{armed}
	u.sel = 0
	u.showDiagnostics() // leave through KEY2
	u.back()
	armed.do(actPress)
	if ran != 0 {
		t.Fatal("a confirmation armed before KEY2 must not fire from a single press after returning")
	}
}

func TestHiddenAccessPointLabelSurvivesShortBSSID(t *testing.T) {
	if got := bssidTail("aa:bb:cc:dd:ee:ff"); got != "dd:ee:ff" {
		t.Fatalf("bssidTail = %q", got)
	}
	if got := bssidTail("aa"); got != "aa" {
		t.Fatalf("bssidTail on a short value = %q", got)
	}
}
