package app

import (
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trufflerr/internal/storage"
)

func testUI(t *testing.T) (*ui, *Controller) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "initial.pcapng")
	if err := openCaptureFile(path); err != nil {
		t.Fatalf("open test capture: %v", err)
	}
	oldRunning := captureRunning.Load()
	t.Cleanup(func() {
		captureRunning.Store(false)
		path := currentCapturePath()
		if captureFileOpen() {
			_, _, _ = closeCaptureFile()
		}
		if path != "" {
			_ = os.Remove(path)
		}
		captureRunning.Store(oldRunning)
	})
	ctl := newController("wlan1", []int{1, 6, 11}, 300*time.Millisecond,
		FilterConfig{DropAck: true, DropRTS: true, DropCTS: true, DropBlockAck: true, DropNullData: true, MinDot11Len: 24})
	ctl.attachSocket(-1, true) // fd -1: settings change, nothing is sent to a kernel
	ctl.SetRunning(true)
	return newUI(ctl), ctl
}

func selectMenuItemByLabel(t *testing.T, u *ui, label string) {
	t.Helper()
	for i, item := range u.items {
		if item.label == label {
			u.sel = i
			return
		}
	}
	t.Fatalf("menu item %q not found in %q", label, u.title)
}

// openFolder walks the menu by label, from the current page downwards.
func openFolder(t *testing.T, u *ui, labels ...string) {
	t.Helper()
	for _, label := range labels {
		selectMenuItemByLabel(t, u, label)
		u.handle(btnPress)
		if u.title != label {
			t.Fatalf("opened page = %q, want %q", u.title, label)
		}
	}
}

func canvasToPNG(c *canvas, path string) error {
	img := image.NewRGBA(image.Rect(0, 0, c.w, c.h))
	for y := 0; y < c.h; y++ {
		for x := 0; x < c.w; x++ {
			i := (y*c.w + x) * 2
			v := uint16(c.pix[i])<<8 | uint16(c.pix[i+1])
			r, g, b := uint8(v>>11)<<3, uint8(v>>5&0x3F)<<2, uint8(v&0x1F)<<3
			img.Set(x, y, color.RGBA{r, g, b, 255})
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}

func TestNavigationWrapsAndFolderNavigation(t *testing.T) {
	u, _ := testUI(t)
	n := len(u.items)
	for i := 0; i < n; i++ {
		u.move(+1)
	}
	if u.sel != 0 {
		t.Fatalf("selection should wrap to first root item, got %d", u.sel)
	}
	u.handle(btnDown)
	u.handle(btnRight)
	if len(u.pages) != 1 || u.title != "Capture" {
		t.Fatalf("folder not opened: depth=%d title=%q", len(u.pages), u.title)
	}
	u.handle(btnLeft)
	if len(u.pages) != 0 || u.title != "HOME" {
		t.Fatalf("back should restore root: depth=%d title=%q", len(u.pages), u.title)
	}
}

func TestCaptureMenuUsesCaptureControlInsteadOfNewFileEntry(t *testing.T) {
	u, _ := testUI(t)
	selectMenuItemByLabel(t, u, "Capture")
	u.handle(btnPress)
	for _, item := range u.items {
		if strings.EqualFold(item.label, "New file") {
			t.Fatal("Capture menu should not contain a redundant New file entry")
		}
	}
	if len(u.items) < 2 || u.items[1].label != "Start / Pause" {
		t.Fatalf("Capture menu should begin with the Start / Pause control: %#v", u.items)
	}
}

func TestFolderNavigationAndControllerSettings(t *testing.T) {
	u, ctl := testUI(t)
	selectMenuItemByLabel(t, u, "Capture")
	u.handle(btnRight) // RIGHT acts as OK: enter Capture folder
	u.handle(btnDown)  // Start / Pause control
	u.handle(btnPress)
	if ctl.Running() {
		t.Error("press on Start / Pause should pause")
	}
	u.handle(btnKey1)
	if !ctl.Running() {
		t.Error("KEY1 should resume")
	}

	u.handle(btnLeft) // back to root
	openFolder(t, u, "Capture", "Source")
	u.handle(btnDown) // Interface
	u.handle(btnDown) // Channels
	before := ctl.ChannelLabel()
	u.handle(btnRight)
	if ctl.ChannelLabel() == before {
		t.Error("RIGHT should cycle the channel preset")
	}
	u.handle(btnLeft)
	if ctl.ChannelLabel() != before {
		t.Error("LEFT should cycle back")
	}

	u.handle(btnDown) // Dwell
	u.handle(btnRight)
	if got := ctl.Dwell(); got != 350*time.Millisecond {
		t.Errorf("dwell = %v, want 350ms", got)
	}
	for i := 0; i < 100; i++ {
		u.handle(btnLeft)
	}
	if got := ctl.Dwell(); got != dwellMin {
		t.Errorf("dwell clamps at %v, got %v", dwellMin, got)
	}
}

func TestFilesFolderShowsFileCountAndUsage(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll("pcapng", 0o755); err != nil {
		t.Fatal(err)
	}
	pcapPath := filepath.Join("pcapng", "saved.pcapng")
	writer, err := NewPcapNGWriter(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WritePacket(time.Now(), testIPv4DataFrame(6, 40000, 80)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	u, _ := testUI(t)
	openFolder(t, u, "Files")
	previousFree := captureFreeBytes.Swap(123456)
	t.Cleanup(func() { captureFreeBytes.Store(previousFree) })
	selectMenuItemByLabel(t, u, "Disk used")
	if got, want := u.items[u.sel].value(), formatStorageBytes(func() int64 { info, _ := os.Stat(pcapPath); return info.Size() }()); got != want {
		t.Errorf("Files disk usage = %q, want %q", got, want)
	}
	if u.items[u.sel].icon() != iconDisk {
		t.Error("Disk used should use the disk icon")
	}
	selectMenuItemByLabel(t, u, "Free disk")
	if got, want := u.items[u.sel].value(), formatStorageBytes(123456); got != want {
		t.Errorf("Files free disk = %q, want %q", got, want)
	}
	if u.items[u.sel].icon() != iconDisk {
		t.Error("Free disk should use the disk icon")
	}
	selectMenuItemByLabel(t, u, "PCAP files")
	if got := u.items[u.sel].value(); got != "1" {
		t.Errorf("PCAP files count = %q, want 1", got)
	}
	u.handle(btnPress) // Open the unified PCAP files browser
	if u.title != "PCAP files" || len(u.items) != 2 || u.items[1].label != "saved.pcapng" {
		t.Fatalf("PCAP browser = title %q, items %#v; want saved.pcapng", u.title, u.items)
	}
	if u.items[1].value != nil {
		t.Fatalf("PCAP file row should not draw the OPEN value at the right edge")
	}
	u.handle(btnDown)  // Select saved.pcapng
	u.handle(btnPress) // Open its details
	if u.title != "saved.pcapng" {
		t.Fatalf("selected file title = %q, want saved.pcapng", u.title)
	}
	u.handle(btnDown) // Analysis status (background job)
	if u.items[u.sel].label != "Analysis" {
		t.Fatalf("first file row = %q, want Analysis", u.items[u.sel].label)
	}
	deadline := time.Now().Add(5 * time.Second)
	for u.items[u.sel].value() != "READY" {
		if time.Now().After(deadline) {
			t.Fatalf("analysis never finished, status %q", u.items[u.sel].value())
		}
		time.Sleep(5 * time.Millisecond)
	}
	u.handle(btnDown)  // Size
	u.handle(btnDown)  // Modified
	u.handle(btnDown)  // Report
	u.handle(btnPress) // open the report sections
	if len(u.items) < 3 || u.items[1].label != "File" || u.items[2].label != "Summary" {
		t.Fatalf("report sections = %#v", u.items)
	}
	u.handle(btnDown)
	u.handle(btnDown)  // Summary
	u.handle(btnPress) // its rows
	if u.items[1].label != "Packets" || u.items[1].value() != "1" {
		t.Errorf("saved capture packet count = %q, want 1", u.items[1].value())
	}
	u.handle(btnLeft) // Back to the sections
	u.handle(btnLeft) // Back to the file
	u.handle(btnLeft) // Back to PCAP files
	u.handle(btnLeft) // Back to Files, selection restored to PCAP files
}

func TestFilesCanBrowseVendorConfigFilesAndTheirEntries(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll("by-vendor", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(storage.PcapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"a.pcapng": "capture-a", "b.pcapng": "capture-b"} {
		if err := os.WriteFile(filepath.Join(storage.PcapDir, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	configs := map[string]string{
		"Alpha.conf":   "b.pcapng\t2048\na.pcapng\t1024\n",
		"Bravo.conf":   "bravo.pcapng\t4096\n",
		"Charlie.conf": "charlie.pcapng\t512\n",
		"Delta.conf":   "delta.pcapng\t256\n",
		"Echo.conf":    "echo.pcapng\t128\n",
		"Foxtrot.conf": "fox.pcapng\t64\n",
		"Golf.conf":    "golf.pcapng\t32\n",
		"Hotel.conf":   "hotel.pcapng\t16\n",
		"India.conf":   "india.pcapng\t8\n",
	}
	for name, contents := range configs {
		if err := os.WriteFile(filepath.Join("by-vendor", name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	u, _ := testUI(t)
	openFolder(t, u, "Files")
	selectMenuItemByLabel(t, u, "By vendor")
	if got := u.items[u.sel].value(); got != "9" {
		t.Fatalf("by-vendor count = %q, want 9", got)
	}
	u.handle(btnPress)
	assertLabels(t, "By vendor", u.items,
		"Back", "Alpha.conf", "Bravo.conf", "Charlie.conf", "Delta.conf", "Echo.conf", "Foxtrot.conf", "Golf.conf", "Hotel.conf", "India.conf")
	for i := 0; i < 9; i++ {
		u.handle(btnDown)
	}
	if u.top == 0 {
		t.Fatal("expected the full vendor config list to require scrolling")
	}

	selectMenuItemByLabel(t, u, "Alpha.conf")
	u.handle(btnPress)
	assertLabels(t, "Alpha.conf", u.items, "Back", "a.pcapng", "b.pcapng")
	if u.items[1].childrenFn == nil && len(u.items[1].children) == 0 {
		t.Fatal("vendor capture entry should open the corresponding PCAPNG file")
	}
	selectMenuItemByLabel(t, u, "a.pcapng")
	u.handle(btnPress)
	assertLabels(t, "a.pcapng", u.items, "Back", "Analysis", "Size", "Modified", "Report", "Export report")
	u.handle(btnLeft)
	if u.title != "Alpha.conf" {
		t.Fatalf("back from PCAPNG file opened %q, want Alpha.conf", u.title)
	}
	u.handle(btnLeft)
	if u.title != "By vendor" {
		t.Fatalf("back from config opened %q, want By vendor", u.title)
	}
	selectMenuItemByLabel(t, u, "Bravo.conf")
	u.handle(btnPress)
	assertLabels(t, "Bravo.conf", u.items, "Back", "bravo.pcapng")
	if got := u.items[1].value(); got != "MISSING" {
		t.Fatalf("missing capture status = %q, want MISSING", got)
	}
}

func TestPCAPFilesFolderListsAllCaptures(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	if err := os.MkdirAll("pcapng", 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		fileName := fmt.Sprintf("capture-%02d.pcapng", i)
		if i == 0 {
			fileName = "capture-2026-12-11-extremely-long-filename.pcapng"
		}
		name := filepath.Join("pcapng", fileName)
		if err := os.WriteFile(name, []byte("pcapng"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := testUI(t)
	entries := u.captureFilesFolder().childrenFn()
	if len(entries) != 10 {
		t.Fatalf("PCAP browser returned %d files, want all 10", len(entries))
	}
	for _, entry := range entries {
		if entry.value != nil {
			t.Errorf("PCAP row %q still has a right-aligned value", entry.label)
		}
		if n := len([]rune(entry.label)); n > 23 {
			t.Errorf("PCAP row label %q has %d runes, want at most 23", entry.label, n)
		}
	}
}

func labelsOf(items []*menuItem) []string {
	labels := make([]string, len(items))
	for i, item := range items {
		labels[i] = item.label
	}
	return labels
}

func assertLabels(t *testing.T, page string, items []*menuItem, want ...string) {
	t.Helper()
	got := labelsOf(items)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%s items = %v, want %v", page, got, want)
	}
}

func TestGPSMenuHasPersistentMasterToggle(t *testing.T) {
	u, ctl := testUI(t)
	openFolder(t, u, "GPS")
	selectMenuItemByLabel(t, u, "GPS functions")
	if got := u.items[u.sel].value(); got != "ON" {
		t.Fatalf("GPS menu toggle starts as %q, want ON", got)
	}
	u.items[u.sel].do(actPress)
	if ctl.GPSEnabled() {
		t.Fatal("LCD GPS master toggle did not switch GPS functions OFF")
	}
	if got := u.items[u.sel].value(); got != "OFF" {
		t.Fatalf("GPS menu toggle after switch = %q, want OFF", got)
	}
	u.items[u.sel].do(actPress)
	if !ctl.GPSEnabled() {
		t.Fatal("LCD GPS master toggle did not switch GPS functions back ON")
	}
	u.back()
	ctl.SetGPSEnabled(false)
	if got := u.items[4].value(); got != "OFF" {
		t.Fatalf("GPS home-menu state after disabling = %q, want OFF", got)
	}
}

func TestMenuLayoutGroupsEachFeatureOnce(t *testing.T) {
	u, ctl := testUI(t)
	assertLabels(t, "HOME", u.items, "Clock", "Capture", "Analyzer", "Network", "GPS", "Security", "Files", "Management")
	if u.items[7].icon() != iconGear {
		t.Fatal("Management must use the dedicated management icon")
	}
	if u.items[4].icon() != iconGPS {
		t.Fatal("GPS must use the dedicated GPS icon")
	}
	if got := u.items[4].value(); got != "NO DONGLE" {
		t.Fatalf("initial GPS summary = %q, want NO DONGLE", got)
	}
	ctl.gps.processNMEALine("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	if got := u.items[4].value(); got != "FIX 8 SAT" {
		t.Fatalf("GPS summary after fix = %q, want FIX 8 SAT", got)
	}
	openFolder(t, u, "GPS")
	selectMenuItemByLabel(t, u, "Lat DD")
	if got := u.items[u.sel].value(); got != "+48.117300" {
		t.Fatalf("LCD latitude DD = %q", got)
	}
	selectMenuItemByLabel(t, u, "Lon DD")
	if got := u.items[u.sel].value(); got != "+11.516667" {
		t.Fatalf("LCD longitude DD = %q", got)
	}
	openFolder(t, u, "Coord formats")
	selectMenuItemByLabel(t, u, "Lat DMS")
	if got := u.items[u.sel].value(); got != `48 07'02.3"N` {
		t.Fatalf("LCD latitude DMS = %q", got)
	}
	u.back()
	u.back()
	icons := map[*icon]string{}
	for _, item := range u.items {
		if other, dup := icons[item.icon()]; dup {
			t.Errorf("root rows %q and %q share an icon", other, item.label)
		}
		icons[item.icon()] = item.label
	}

	openFolder(t, u, "Capture")
	assertLabels(t, "Capture", u.items, "Back", "Start / Pause", "Save Capture", "Packets", "Started", "Source", "Drop filters")
	openFolder(t, u, "Source")
	assertLabels(t, "Source", u.items, "Back", "Interface", "Channels", "Dwell")
	u.handle(btnLeft)
	openFolder(t, u, "Drop filters")
	assertLabels(t, "Drop filters", u.items, "Back", "Drop ACK", "Drop RTS", "Drop CTS", "Drop BlockAck", "Drop Null", "Min length")
	u.handle(btnLeft)
	u.handle(btnLeft)

	ctl.SetLiveMonitor(true)
	openFolder(t, u, "Analyzer")
	assertLabels(t, "Analyzer", u.items, "Back", "Live monitor", "Protocol", "Live packets", "Wi-Fi APs", "Session stats")
	if !ctl.LiveMonitor() {
		t.Fatal("live monitor should be enabled before toggling it in Analyzer")
	}
	u.items[1].do(actPress)
	if ctl.LiveMonitor() {
		t.Fatal("Analyzer live monitor item did not disable live monitor")
	}
	u.items[1].do(actPress)
	if !ctl.LiveMonitor() {
		t.Fatal("Analyzer live monitor item did not re-enable live monitor")
	}
	u.handle(btnLeft)

	openFolder(t, u, "Files")
	assertLabels(t, "Files", u.items, "Back", "PCAP files", "By vendor", "Last capture", "Disk used", "Free disk")
	for _, label := range []string{"Disk used", "Free disk"} {
		selectMenuItemByLabel(t, u, label)
		if u.items[u.sel].icon() != iconDisk {
			t.Errorf("Files item %q should use the disk icon", label)
		}
	}
	openFolder(t, u, "Last capture")
	assertLabels(t, "Last capture", u.items, "Back", "Export Last", "Delete Last")
	u.handle(btnLeft)
	u.handle(btnLeft)

	openFolder(t, u, "Management", "Display")
	assertLabels(t, "Display", u.items, "Back", "Brightness", "Color", "Monochrome", "Invert colors", "Rotation", "Startup splash")
	u.handle(btnLeft)

	u.handle(btnLeft)
	openFolder(t, u, "Management")
	selectMenuItemByLabel(t, u, "Diagnostics")
	u.handle(btnPress)
	assertLabels(t, "DIAGNOSTICS", u.items, "Back", "Write status", "Disk guard", "Kernel drops", "Queue freezes", "Write errors", "Malformed ring", "Kernel packets", "Frames received", "Current file", "File rollovers", "Max file", "Min free")
	u.handle(btnLeft)
	u.handle(btnLeft)

	openFolder(t, u, "Management", "System")
	assertLabels(t, "System", u.items, "Back", "Restart", "Exit", "Power off")
}

func TestNoLabelAppearsTwiceOnOnePage(t *testing.T) {
	u, _ := testUI(t)
	var walk func(path string, items []*menuItem)
	walk = func(path string, items []*menuItem) {
		seen := map[string]bool{}
		for _, item := range items {
			if seen[item.label] {
				t.Errorf("%s contains %q twice", path, item.label)
			}
			seen[item.label] = true
			children := item.children
			if item.childrenFn != nil {
				children = item.childrenFn()
			}
			if len(children) > 0 {
				walk(path+"/"+item.label, children)
			}
		}
	}
	walk("HOME", u.items)
}

func TestStartupSplashToggleInDisplay(t *testing.T) {
	u, ctl := testUI(t)
	openFolder(t, u, "Management", "Display")
	selectMenuItemByLabel(t, u, "Startup splash")
	if u.items[u.sel].value() != "ON" {
		t.Fatal("splash should default to ON")
	}
	u.handle(btnRight)
	if ctl.SplashEnabled() || u.items[u.sel].value() != "OFF" {
		t.Fatal("RIGHT should disable the startup splash")
	}
}

func TestDisplayBrightnessHasTenPercentMinimum(t *testing.T) {
	u, ctl := testUI(t)
	openFolder(t, u, "Management", "Display")
	selectMenuItemByLabel(t, u, "Brightness")
	if got, want := u.items[u.sel].value(), "100%"; got != want {
		t.Fatalf("default brightness label = %q, want %q", got, want)
	}
	u.handle(btnLeft)
	if got, want := ctl.Brightness(), 90; got != want {
		t.Fatalf("LEFT brightness = %d, want %d", got, want)
	}
	for i := 0; i < 20; i++ {
		u.handle(btnLeft)
	}
	if got, want := ctl.Brightness(), lcdBrightnessMin; got != want {
		t.Fatalf("minimum brightness = %d, want %d", got, want)
	}
	if got, want := u.items[u.sel].value(), "10%"; got != want {
		t.Fatalf("minimum brightness label = %q, want %q", got, want)
	}
	u.handle(btnLeft)
	if ctl.Brightness() != lcdBrightnessMin {
		t.Fatalf("brightness moved below minimum: %d", ctl.Brightness())
	}
	u.handle(btnRight)
	if got, want := ctl.Brightness(), 20; got != want {
		t.Fatalf("RIGHT brightness = %d, want %d", got, want)
	}
}

func TestDiagnosticsIsInManagement(t *testing.T) {
	u, _ := testUI(t)
	selectMenuItemByLabel(t, u, "Files")
	u.handle(btnPress)
	assertLabels(t, "Files", u.items, "Back", "PCAP files", "By vendor", "Last capture", "Disk used", "Free disk")
	u.handle(btnLeft)
	openFolder(t, u, "Management")
	selectMenuItemByLabel(t, u, "Diagnostics")
	u.handle(btnPress)
	if u.title != "DIAGNOSTICS" {
		t.Fatalf("title = %q, want DIAGNOSTICS", u.title)
	}
	if u.items[1].label != "Write status" || u.items[2].label != "Disk guard" {
		t.Fatalf("verdict rows must come first, got %v", labelsOf(u.items[:3]))
	}
	u.handle(btnKey2)
	if u.title != "Management" {
		t.Fatalf("KEY2 should return to Management, got %q", u.title)
	}
}

func TestCaptureMenuHonoursDiskGuardLikeKey1(t *testing.T) {
	u, ctl := testUI(t)
	ctl.SetRunning(false)
	captureStorageLow.Store(true)
	t.Cleanup(func() { captureStorageLow.Store(false) })
	openFolder(t, u, "Capture")
	selectMenuItemByLabel(t, u, "Start / Pause")
	u.handle(btnPress)
	if ctl.Running() || u.notice != "LOW DISK - SAVE CAPTURE" {
		t.Fatalf("menu must refuse to resume on low disk; running=%v notice=%q", ctl.Running(), u.notice)
	}
}

func TestSaveCaptureWithoutOpenFileSaysSo(t *testing.T) {
	u, ctl := testUI(t)
	if _, _, err := ctl.SaveAndStop(); err != nil {
		t.Fatal(err)
	}
	openFolder(t, u, "Capture")
	selectMenuItemByLabel(t, u, "Save Capture")
	u.handle(btnPress)
	u.handle(btnPress)
	if u.notice != "NO OPEN CAPTURE" {
		t.Fatalf("notice = %q, want NO OPEN CAPTURE", u.notice)
	}
}

func TestFitRowNeverOverlaps(t *testing.T) {
	for _, tc := range []struct{ label, value string }{
		{"Destination", "2001:db8:1234:5678::1"},
		{"Frames received", "123.45M"},
		{"Hostname", "very-long-hostname-123"},
		{"Interface filter", "wlan1"},
		{"Back", ""},
		{"An extremely long label for a row", ""},
	} {
		l, v := fitRow(tc.label, tc.value)
		n := len([]rune(l)) + len([]rune(v))
		if v != "" {
			n++
		}
		if n > rowGlyphs {
			t.Errorf("fitRow(%q,%q) = %q,%q uses %d glyphs, max %d", tc.label, tc.value, l, v, n, rowGlyphs)
		}
		if v != "" && len([]rune(l)) < 6 && len([]rune(tc.label)) >= 6 {
			t.Errorf("fitRow(%q,%q) squeezed the label to %q", tc.label, tc.value, l)
		}
	}
	if l, v := fitRow("Hostname", "extraordinarily-long-hostname"); l != "Hostname" {
		t.Errorf("a label that fits must survive a long value, got %q (value %q)", l, v)
	}
	if l, v := fitRow("MAC", "aa:bb:cc:dd:ee:ff"); l != "MAC" || v != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("a MAC must never be clipped when the label is short, got %q,%q", l, v)
	}
	if l, v := fitRow("Interface filter", "ALL"); l != "Interface filter" || v != "ALL" {
		t.Errorf("short rows must be untouched, got %q,%q", l, v)
	}
}

func TestStatusWordDistinguishesIdleFromSaved(t *testing.T) {
	u, ctl := testUI(t)
	if got := u.captureStatus(); !strings.HasPrefix(got, "REC") {
		t.Fatalf("running status = %q", got)
	}
	ctl.SetRunning(false)
	if got := u.captureStatus(); got != "PAUSE" {
		t.Fatalf("paused status = %q", got)
	}
	if _, _, err := ctl.SaveAndStop(); err != nil {
		t.Fatal(err)
	}
	if got := u.captureStatus(); got != "SAVED" {
		t.Fatalf("saved status = %q", got)
	}
}

func TestRenderLongTitleAndNoticeStayInsideTheirAreas(t *testing.T) {
	u, _ := testUI(t)
	u.title = "260101_1200_wlan1_extra_long.pcapng"
	u.setNotice("PRESS OK TWICE TO RESTART")
	c := newCanvas(lcdW, lcdH)
	u.render(c) // must not panic; overlap is covered by the fitRow/clipText tests
	if got := clipText(u.title, 19); len([]rune(got)) != 19 || !strings.HasSuffix(got, "…") {
		t.Fatalf("clipText = %q", got)
	}
}

func TestPCAPFileCountExcludesTheLiveFile(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if err := os.MkdirAll("pcapng", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("pcapng", "old.pcapng"), []byte("pcapng"), 0o644); err != nil {
		t.Fatal(err)
	}
	u, ctl := testUI(t)
	live := filepath.Join("pcapng", "live.pcapng")
	if _, _, err := ctl.SaveAndStop(); err != nil {
		t.Fatal(err)
	}
	if err := openCaptureFile(live); err != nil {
		t.Fatal(err)
	}
	if err := flushCapture(); err != nil {
		t.Fatal(err)
	}
	count, size, ok := u.storageStats()
	if !ok || count != 1 {
		t.Fatalf("count = %d ok=%v; the browser lists 1 finished file, the live one must not be counted", count, ok)
	}
	if size <= int64(len("pcapng")) {
		t.Fatalf("size %d must still include the live file", size)
	}
}

func TestNetworkCountLabelMatchesListCap(t *testing.T) {
	if countLabel(5) != "5" || countLabel(networkListLimit) != "100" || countLabel(networkListLimit+1) != "100+" {
		t.Fatalf("countLabel wrong: %s %s %s", countLabel(5), countLabel(networkListLimit), countLabel(networkListLimit+1))
	}
	if got := len(capRecords(make([]int, 250))); got != networkListLimit {
		t.Fatalf("capRecords len = %d", got)
	}
}

func TestFilterItemsNAWithoutRadiotap(t *testing.T) {
	u, ctl := testUI(t)
	ctl.attachSocket(-1, false)
	openFolder(t, u, "Capture", "Drop filters")
	u.handle(btnDown) // Drop ACK
	if v := u.items[u.sel].value(); v != "n/a" {
		t.Errorf("value = %q, want n/a", v)
	}
	u.handle(btnPress)
	if !ctl.Filter().DropAck {
		t.Error("toggle must be ignored when the filter is unavailable")
	}
	ctl.attachSocket(-1, true)
	before := ctl.Filter().DropAck
	u.handle(btnRight)
	if ctl.Filter().DropAck == before {
		t.Error("RIGHT should act as OK and toggle a filter")
	}
	u.handle(btnPress)
	if ctl.Filter().DropAck != before {
		t.Error("central press should remain an OK action")
	}
}

func TestSaveAndStartNewCaptureFromUI(t *testing.T) {
	// StartNewFile intentionally uses the application's relative pcapng/
	// data directory. Isolate that directory so the test leaves no files
	// behind in the source tree.
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
	u, ctl := testUI(t)
	oldPath := currentCapturePath()
	selectMenuItemByLabel(t, u, "Capture")
	u.handle(btnRight) // Capture folder via RIGHT/OK
	u.handle(btnDown)  // Capture row
	u.handle(btnDown)  // Save & stop row
	u.handle(btnRight) // arm confirmation via RIGHT/OK
	u.handle(btnRight) // confirm save via RIGHT/OK
	if ctl.CaptureFileOpen() {
		t.Fatal("save & stop should close the pcap file")
	}
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("saved pcap missing: %v", err)
	}

	// Return to the Capture control; it starts a fresh file when none is open.
	u.handle(btnUp)    // Capture
	u.handle(btnRight) // RIGHT acts as start
	if !ctl.CaptureFileOpen() || !ctl.Running() {
		t.Fatal("RIGHT should open a new file and resume capture")
	}
	if currentCapturePath() == oldPath {
		t.Fatal("new capture must use a different file")
	}
	if got := filepath.Base(currentCapturePath()); !strings.Contains(got, "wlan1") {
		t.Fatalf("new capture filename %q does not include active interface wlan1", got)
	}
}

func TestConfirmItemNeedsTwoConsecutivePresses(t *testing.T) {
	u, _ := testUI(t)
	var ran int
	it := u.confirmItem(iconExit, "Exit", func() { ran++ })
	it.do(actPress)
	if ran != 0 || it.value() != "PRESS AGAIN" {
		t.Fatalf("first press must only arm (ran=%d value=%q)", ran, it.value())
	}
	it.do(actRight)
	if ran != 0 || it.value() != "" {
		t.Fatal("non-confirm action must cancel the pending confirmation")
	}
	it.do(actPress)
	it.do(actPress)
	if ran != 1 {
		t.Errorf("second consecutive press must run, ran=%d", ran)
	}
}

func TestPCAPDisplayTime(t *testing.T) {
	for _, tc := range []struct {
		path, want string
	}{
		{"pcapng/261211_2115_wlan0.pcapng", "21:15"},
		{"pcapng/261211_2115_wlan0_01.pcapng", "21:15"},
		{"pcapng/20261211_152712_wlan0.pcapng", "15:27"},
		{"pcapng/20261211_152712_01.pcapng", "15:27"},
		{"pcapng/custom-name.pcapng", ""},
		{"", ""},
	} {
		if got := pcapDisplayTime(tc.path); got != tc.want {
			t.Errorf("pcapDisplayTime(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestHorizontalButtonsAreNotRepeated(t *testing.T) {
	if repeats(btnLeft) || repeats(btnRight) {
		t.Fatal("LEFT/RIGHT must not auto-repeat because they can act as BACK/OK")
	}
	if !repeats(btnUp) || !repeats(btnDown) {
		t.Fatal("UP/DOWN should retain auto-repeat for menu navigation")
	}
}

func TestPresets(t *testing.T) {
	p := buildChannelPresets([]int{1, 6, 11})
	if p[0].label != "hop 1,6,11" {
		t.Errorf("first preset = %q", p[0].label)
	}
	seen := map[string]bool{}
	for _, x := range p {
		if seen[x.label] {
			t.Errorf("duplicate preset %q", x.label)
		}
		seen[x.label] = true
	}
	for _, want := range []string{"hop 1-11", "hop 1-13", "lock 1", "lock 13"} {
		if !seen[want] {
			t.Errorf("missing preset %q", want)
		}
	}
}

// Set UI_PNG_DIR=/some/dir to write screenshots of the menu.
func TestRenderPNG(t *testing.T) {
	dir := os.Getenv("UI_PNG_DIR")
	u, ctl := testUI(t)
	c := newCanvas(lcdW, lcdH)
	u.render(c)
	if dir == "" {
		return
	}
	save := func(name string) {
		u.render(c)
		if err := canvasToPNG(c, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	save("home.png")
	openFolder(t, u, "Capture")
	save("capture.png")
	openFolder(t, u, "Source")
	save("source.png")
	u.handle(btnLeft)
	u.handle(btnLeft)
	openFolder(t, u, "Network")
	save("network.png")
	u.handle(btnLeft)
	openFolder(t, u, "Files")
	save("files.png")
	u.handle(btnLeft)
	u.handle(btnKey2)
	u.noticeAt = time.Time{}
	save("diagnostics.png")
	u.handle(btnKey2)
	u.setNotice("PRESS OK TWICE TO RESTART")
	save("notice.png")
	ctl.SetRunning(false)
}

func TestNewControllerStartsIdle(t *testing.T) {
	captureRunning.Store(true)
	ctl := newController("wlan1", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	if ctl.Running() {
		t.Fatal("new controller must not start packet capture automatically")
	}
	if ctl.CaptureFileOpen() {
		t.Fatal("new controller must not create a capture file automatically")
	}
}

func TestIdleCaptureCanBeStartedFromCaptureMenu(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	if captureFileOpen() {
		t.Fatal("test requires no open capture file")
	}
	oldInitialOutput := initialCaptureOutput
	initialCaptureOutput = ""
	t.Cleanup(func() { initialCaptureOutput = oldInitialOutput })

	ctl := newController("wlan1", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	ctl.attachSocket(-1, true)
	u := newUI(ctl)
	if ctl.Running() || ctl.CaptureFileOpen() {
		t.Fatal("controller must be idle before user input")
	}

	selectMenuItemByLabel(t, u, "Capture")
	u.handle(btnRight) // Open the Capture folder.
	u.handle(btnDown)  // Skip the Back row and select Capture.
	u.handle(btnRight) // Start Capture.
	if !ctl.Running() || !ctl.CaptureFileOpen() {
		t.Fatal("Capture menu action should create a file and start recording")
	}

	ctl.SetRunning(false)
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatalf("close test capture: %v", err)
	}
}

func TestAnalyzerProtocolFilterAndAppearanceColorMenu(t *testing.T) {
	u, ctl := testUI(t)
	resetPacketLedger()
	defer resetPacketLedger()
	livePacketLedger.add(PacketInfo{Protocol: "HTTP"})
	livePacketLedger.add(PacketInfo{Protocol: "DNS"})

	openFolder(t, u, "Analyzer")
	u.handle(btnDown)  // Live monitor
	u.handle(btnDown)  // Protocol
	u.handle(btnRight) // ALL -> TCP
	if u.filterMode != "TCP" {
		t.Fatalf("protocol filter = %q, want TCP", u.filterMode)
	}
	u.handle(btnDown) // Live packets
	if got := u.items[u.sel].value(); got != "1" {
		t.Fatalf("TCP matched count = %q, want 1", got)
	}
	u.handle(btnPress) // Open Packets filtered to TCP: Back, Latest, one match
	if u.title != "Live packets" || len(u.items) != 3 || u.items[1].label != "Latest" || !strings.HasPrefix(u.items[2].label, "HTTP") {
		t.Fatalf("TCP packet list did not filter out DNS: title=%q items=%#v", u.title, u.items)
	}
	u.handle(btnLeft) // back to Analyzer
	u.handle(btnLeft) // back to root (selection restored on Analyzer)
	openFolder(t, u, "Management", "Display")
	selectMenuItemByLabel(t, u, "Color")
	u.handle(btnRight) // Teal -> Green
	if got := ctl.Theme(); got != "Green" {
		t.Fatalf("theme = %q, want Green", got)
	}
	selectMenuItemByLabel(t, u, "Monochrome")
	if got := u.items[u.sel].value(); got != "OFF" {
		t.Fatalf("initial monochrome setting = %q, want OFF", got)
	}
	u.handle(btnPress)
	if got := u.items[u.sel].value(); got != "ON" || !ctl.Settings().Monochrome {
		t.Fatalf("monochrome setting = %q, persisted=%v; want ON", got, ctl.Settings().Monochrome)
	}
	u.handle(btnPress)

	selectMenuItemByLabel(t, u, "Invert colors")
	if got := u.items[u.sel].value(); got != "OFF" {
		t.Fatalf("initial invert setting = %q, want OFF", got)
	}
	u.handle(btnPress)
	if got := u.items[u.sel].value(); got != "ON" || !ctl.Settings().InvertColors {
		t.Fatalf("invert setting = %q, persisted=%v; want ON", got, ctl.Settings().InvertColors)
	}
	applyTheme("Teal")
}

func TestInterfaceChangeRequiresDoublePressToRestart(t *testing.T) {
	u, ctl := testUI(t)
	ctl.SetRunning(false)
	if _, _, err := ctl.SaveAndStop(); err != nil {
		t.Fatal(err)
	}
	ctl.SetInterfaces([]wifiInterface{
		{Name: "wlan1", Kind: interfaceKindWiFi},
		{Name: "eth0", Kind: interfaceKindEthernet},
	})
	restarts := 0
	ctl.SetOnInterfaceRestart(func() error {
		restarts++
		return nil
	})

	openFolder(t, u, "Capture", "Source")
	u.handle(btnDown) // Interface
	u.handle(btnRight)
	if got := ctl.Interface(); got != "eth0" {
		t.Fatalf("selected interface = %q, want eth0", got)
	}
	if restarts != 0 {
		t.Fatal("changing the selection must not restart the service")
	}
	u.handle(btnPress)
	if restarts != 0 {
		t.Fatal("first center press must only arm the confirmation")
	}
	if got := u.items[u.sel].value(); got != "PRESS AGAIN" {
		t.Fatalf("confirmation value = %q, want PRESS AGAIN", got)
	}
	u.handle(btnPress)
	if restarts != 1 {
		t.Fatalf("restart callback calls = %d, want 1 after second center press", restarts)
	}
}

func TestSystemRestartAndKey3Shortcut(t *testing.T) {
	u, ctl := testUI(t)
	restarts := 0
	ctl.SetOnServiceRestart(func() error {
		restarts++
		return nil
	})

	// KEY3 uses a guarded double press from any menu page.
	u.handle(btnKey3)
	if restarts != 0 || u.notice != "KEY3 AGAIN: RESTART" {
		t.Fatalf("first KEY3 press should arm restart; calls=%d notice=%q", restarts, u.notice)
	}
	u.handle(btnKey3)
	if restarts != 1 || u.notice != "RESTARTING..." {
		t.Fatalf("second KEY3 press should request restart; calls=%d notice=%q", restarts, u.notice)
	}

	// System → Restart requires the normal double-confirm action.
	openFolder(t, u, "Management", "System")
	u.handle(btnDown) // Restart
	if u.items[u.sel].label != "Restart" {
		t.Fatalf("selected System item = %q, want Restart", u.items[u.sel].label)
	}
	u.handle(btnPress)
	if restarts != 1 {
		t.Fatal("first confirmation must not restart")
	}
	u.handle(btnPress)
	if restarts != 2 {
		t.Fatalf("System restart calls = %d, want 2 total", restarts)
	}
}

func TestNetworkMenuIncludesIntelligenceAndInterfaceFilter(t *testing.T) {
	u, ctl := testUI(t)
	info := PacketInfo{
		At: time.Now(), SourceMAC: "02:00:00:00:00:31", SourceIP: "192.0.2.31",
	}
	observeNetworkPacket(info, "eth0", "capture.pcapng")
	if len(filterDevicesByInterface(networkDeviceRecords(20), "eth0")) != 1 {
		t.Fatal("interface filter should return records for the selected interface")
	}
	if len(filterDevicesByInterface(networkDeviceRecords(20), "wlan9")) != 0 {
		t.Fatal("interface filter should exclude records from other interfaces")
	}

	openFolder(t, u, "Network")
	wantItems := []string{"Back", "Interface filter", "Devices", "IP Protocols", "Connections"}
	if len(u.items) != len(wantItems) {
		t.Fatalf("Network menu has %d items, want %d: %#v", len(u.items), len(wantItems), u.items)
	}
	for i, want := range wantItems {
		if u.items[i].label != want {
			t.Fatalf("Network menu item %d = %q, want %q", i, u.items[i].label, want)
		}
	}
	if u.items[1].value() != "ALL" {
		t.Fatalf("default interface filter = %q, want ALL", u.items[1].value())
	}
	openFolder(t, u, "IP Protocols")
	assertLabels(t, "IP Protocols", u.items, "Back", "DHCP", "DNS", "ARP", "IPv6")
	u.handle(btnLeft)
	u.sel = 1
	u.handle(btnRight)
	if got := u.items[1].value(); got != "eth0" {
		t.Fatalf("cycled interface filter = %q, want eth0", got)
	}
	if ctl.Interface() != "wlan1" {
		t.Fatal("Network interface filtering must not change the capture interface")
	}
}

func TestKEY2OpensAndClosesDiagnostics(t *testing.T) {
	u, _ := testUI(t)
	originalTitle := u.title
	originalItems := u.items
	u.handle(btnKey2)
	if u.title != "DIAGNOSTICS" || len(u.items) < 8 {
		t.Fatalf("KEY2 diagnostics page = title %q, items %d", u.title, len(u.items))
	}
	for _, label := range []string{"Kernel packets", "Kernel drops", "Frames received"} {
		found := false
		for _, item := range u.items {
			if item.label == label {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("diagnostics page is missing %q", label)
		}
	}
	for _, label := range []string{"Disk used", "Free disk"} {
		for _, item := range u.items {
			if item.label == label {
				t.Errorf("%q should be shown in Files, not Diagnostics", label)
			}
		}
	}
	u.handle(btnKey2)
	if u.title != originalTitle || len(u.items) != len(originalItems) {
		t.Fatalf("second KEY2 should return to prior page, got %q with %d items", u.title, len(u.items))
	}
}

// seedLongNetworkData fills every Network list with deliberately oversized
// strings (IPv6, long hostnames and domains) so the layout tests exercise
// the worst case.
func seedLongNetworkData(t *testing.T) {
	t.Helper()
	longHost := "extraordinarily-long-hostname-for-layout-testing.example.internal"
	longV6 := "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
	now := time.Now()
	observeDevice("02:00:00:00:00:41", longV6, longHost, "wlan1-with-a-long-name", "c.pcapng", now)
	observeIPv6Record(storage.IPv6ObservationRecord{
		Kind: "Neighbor Advertisement", Address: longV6, MAC: "02:00:00:00:00:41",
		Detail: longHost, Interface: "wlan1-with-a-long-name", LastSeen: now, FirstSeen: now,
	}, now)
	observeNetworkPacket(PacketInfo{
		At: now, SourceMAC: "02:00:00:00:00:42", SourceIP: longV6, DestIP: longV6,
		DNSDomain: longHost, DNSQueryType: "AAAA", DNSID: 7, Protocol: "DNS",
		SourcePort: 40000, DestPort: 53, HasPorts: true, TransportProtocol: "UDP",
	}, "wlan1-with-a-long-name", "c.pcapng")
	livePacketLedger.add(PacketInfo{
		At: now, Protocol: "DHCPv6", SourceIP: longV6, DestIP: longV6,
		SourceMAC: "02:00:00:00:00:41", DestMAC: "33:33:00:01:00:02", Length: 1500,
		Frame: "Ethernet II / IPv6 / UDP / DHCPv6 with extra", HasPorts: true,
	})
}

// everyRowFits walks the whole menu tree, opening dynamic folders, and
// checks that each row's label and value fit the row without overlapping.
func everyRowFits(t *testing.T, path string, items []*menuItem, depth int) int {
	t.Helper()
	rows := 0
	for _, it := range items {
		value := ""
		if it.value != nil {
			value = it.value()
		}
		l, v := fitRow(it.label, value)
		n := len([]rune(l)) + len([]rune(v))
		if v != "" {
			n++
		}
		if n > rowGlyphs {
			t.Errorf("%s/%s: %q + %q needs %d glyphs, row has %d", path, it.label, l, v, n, rowGlyphs)
		}
		rows++
		children := it.children
		if it.childrenFn != nil {
			children = it.childrenFn()
		}
		if depth < 6 && len(children) > 0 {
			rows += everyRowFits(t, path+"/"+it.label, children, depth+1)
		}
	}
	return rows
}

func TestEveryMenuRowFitsTheScreenWithWorstCaseData(t *testing.T) {
	u, _ := testUI(t)
	resetPacketLedger()
	t.Cleanup(resetPacketLedger)
	seedLongNetworkData(t)
	if rows := everyRowFits(t, "HOME", u.items, 0); rows < 100 {
		t.Fatalf("walked only %d rows; the tree walk is not reaching dynamic lists", rows)
	}
}

func TestClipTextAndCompactAgree(t *testing.T) {
	for _, s := range []string{"", "abc", "abcdefghij", "привет-мир-длинная-строка"} {
		for n := 0; n <= 12; n++ {
			got := clipText(s, n)
			if len([]rune(got)) > n && n >= 0 {
				t.Errorf("clipText(%q,%d)=%q is too long", s, n, got)
			}
			if got != compactLCDValue(s, n) {
				t.Errorf("compactLCDValue diverged for %q,%d", s, n)
			}
		}
	}
}

// Set UI_PNG_DIR to also write screenshots of worst-case (very long) data.
func TestRenderStressPNG(t *testing.T) {
	dir := os.Getenv("UI_PNG_DIR")
	if dir == "" {
		t.Skip("UI_PNG_DIR not set")
	}
	u, _ := testUI(t)
	resetPacketLedger()
	t.Cleanup(resetPacketLedger)
	seedLongNetworkData(t)
	c := newCanvas(lcdW, lcdH)
	save := func(name string) {
		u.render(c)
		if err := canvasToPNG(c, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	openFolder(t, u, "Network", "Devices")
	save("stress_devices.png")
	u.handle(btnDown)
	u.handle(btnPress)
	save("stress_device_detail.png")
	u.handle(btnLeft)
	u.handle(btnLeft)
	openFolder(t, u, "IP Protocols")
	selectMenuItemByLabel(t, u, "IPv6")
	u.handle(btnPress)
	save("stress_ipv6.png")
	u.handle(btnDown)
	u.handle(btnPress)
	save("stress_ipv6_detail.png")
	u.handle(btnLeft)
	u.handle(btnLeft)
	selectMenuItemByLabel(t, u, "DNS")
	u.handle(btnPress)
	u.handle(btnDown)
	u.handle(btnPress)
	save("stress_dns_detail.png")
	u.handle(btnLeft)
	u.handle(btnLeft)
	u.handle(btnLeft)
	u.handle(btnLeft)
	openFolder(t, u, "Analyzer", "Live packets")
	save("stress_packets.png")
}

func TestSessionAndWiFiMenusRenderLiveData(t *testing.T) {
	liveSession.reset()
	liveAPs.Reset()
	t.Cleanup(func() { liveSession.reset(); liveAPs.Reset() })
	u, _ := testUI(t)

	openFolder(t, u, "Analyzer")
	openFolder(t, u, "Session stats")
	if u.items[len(u.items)-1].label != "No traffic yet" {
		t.Fatalf("empty session should say so: %#v", u.items)
	}
	u.handle(btnLeft)
	u.handle(btnLeft)

	liveSession.add(PacketInfo{At: time.Now(), Length: 100, Protocol: "TCP", SourceIP: "10.0.0.1", DestIP: "10.0.0.2"})
	liveAPs.ObserveBeacon(testBeacon(testBSSID, 0, testIE(0, []byte("LabNet")...)), -48, 2412, 0, time.Now())

	openFolder(t, u, "Analyzer")
	openFolder(t, u, "Session stats")
	labels := []string{}
	for _, it := range u.items {
		labels = append(labels, it.label)
	}
	joined := strings.Join(labels, ",")
	if !strings.Contains(joined, "Summary") {
		t.Fatalf("session stats lack a Summary section: %v", labels)
	}
	for _, removed := range []string{"Since", "Live monitor"} {
		if strings.Contains(joined, removed) {
			t.Fatalf("Session stats still contains %q: %v", removed, labels)
		}
	}
	u.handle(btnLeft)
	u.handle(btnLeft)

	openFolder(t, u, "Analyzer", "Wi-Fi APs")
	found := false
	for _, it := range u.items {
		if it.label == "LabNet" {
			found = true
		}
	}
	if !found {
		t.Fatalf("access point missing from the Wi-Fi list")
	}
}

func TestWiFiSecurityIsInHomeMenuWithCompactStatus(t *testing.T) {
	liveWiFiSecurity.reset()
	u, _ := testUI(t)
	assertLabels(t, "HOME", u.items, "Clock", "Capture", "Analyzer", "Network", "GPS", "Security", "Files", "Management")
	for _, item := range u.items {
		if item.label == "Gopher" {
			t.Fatal("Gopher mode should be removed from the home menu")
		}
	}
	for _, item := range u.items {
		if item.label == "Security" && item.value() != "Wi-Fi" {
			t.Fatalf("Security home status = %q, want Wi-Fi", item.value())
		}
	}
	openFolder(t, u, "Security")
	assertLabels(t, "Security", u.items, "Back", "Interface", "Frame activity", "AP profiles")
	if u.items[1].value() != "Wi-Fi" {
		t.Fatalf("Security interface label = %q, want Wi-Fi", u.items[1].value())
	}
	for _, item := range u.items[2:] {
		switch item.label {
		case "Frame activity":
			if got := item.value(); got != "OPEN" {
				t.Errorf("Security folder %q status = %q, want OPEN", item.label, got)
			}
		case "AP profiles":
			if got := item.value(); got != "0" {
				t.Errorf("AP profile count = %q, want 0", got)
			}
		}
	}
	openFolder(t, u, "Frame activity")
	for _, item := range u.items {
		if item.label == "Burst status" && item.value() != "QUIET" {
			t.Errorf("idle burst status = %q, want QUIET", item.value())
		}
	}
	u.handle(btnLeft)
	openFolder(t, u, "AP profiles")
	if len(u.items) != 2 || u.items[1].label != "NONE" {
		t.Fatalf("empty AP profiles view = %#v, want NONE placeholder", labelsOf(u.items))
	}
	u.handle(btnLeft)
	for _, item := range u.items {
		if item.label == "Note" || strings.Contains(strings.ToUpper(item.label), "NO WIFI") {
			t.Fatalf("Security LCD should not show noisy note/connection banners: %#v", labelsOf(u.items))
		}
	}
}

func TestSecurityInterfaceStatusUnknownIsDash(t *testing.T) {
	u, _ := testUI(t)
	u.ctl.mu.Lock()
	u.ctl.ifaceKind = "unknown-interface-kind"
	u.ctl.mu.Unlock()

	var security *menuItem
	for _, item := range u.items {
		if item.label == "Security" {
			security = item
			break
		}
	}
	if security == nil {
		t.Fatal("Security menu item not found")
	}
	if got := security.value(); got != "—" {
		t.Fatalf("unknown Security status = %q, want —", got)
	}
	openFolder(t, u, "Security")
	if got := u.items[1].value(); got != "—" {
		t.Fatalf("unknown interface row = %q, want —", got)
	}
}

func TestWiFiSecurityCountsOnlyManagementDeauthAndDisassoc(t *testing.T) {
	var monitor wifiSecurityMonitor
	now := time.Now()
	deauth := make([]byte, 24)
	binary.LittleEndian.PutUint16(deauth[:2], uint16(12<<4))
	disassoc := make([]byte, 24)
	binary.LittleEndian.PutUint16(disassoc[:2], uint16(10<<4))
	data := make([]byte, 24)
	binary.LittleEndian.PutUint16(data[:2], uint16(frameTypeData<<2))

	for i := 0; i < 21; i++ {
		monitor.observeFrame(deauth, now.Add(time.Duration(i)*time.Second))
	}
	monitor.observeFrame(disassoc, now)
	monitor.observeFrame(data, now)

	s := monitor.snapshot(now.Add(20 * time.Second))
	if s.DeauthTotal != 21 || s.DeauthLastMinute != 21 || s.DisassocTotal != 1 || s.DisassocLastMinute != 1 {
		t.Fatalf("unexpected security counts: %+v", s)
	}
	if got := monitor.snapshot(now.Add(2 * time.Minute)); got.DeauthLastMinute != 0 || got.DisassocLastMinute != 0 {
		t.Fatalf("old events must age out of the rolling window: %+v", got)
	}
}

func TestSSIDProfileMismatchesNeedSameNameAndDifferentProfiles(t *testing.T) {
	aps := []APRecord{
		{SSID: "Office", BSSID: "00:00:00:00:00:01", Security: "WPA2-PSK", PMF: "capable"},
		{SSID: "Office", BSSID: "00:00:00:00:00:02", Security: "OPEN"},
		{SSID: "Guest", BSSID: "00:00:00:00:00:03", Security: "OPEN"},
		{SSID: "Guest", BSSID: "00:00:00:00:00:04", Security: "OPEN"},
		{SSID: "<hidden>", BSSID: "00:00:00:00:00:05", Security: "WPA2-PSK"},
	}
	got := ssidProfileMismatches(aps)
	if len(got) != 1 || got[0].SSID != "Office" || len(got[0].APs) != 2 {
		t.Fatalf("profile mismatches = %+v, want only Office", got)
	}
}
