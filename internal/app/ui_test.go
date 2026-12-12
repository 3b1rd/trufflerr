package app

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	u.handle(btnPress)
	for _, item := range u.items {
		if strings.EqualFold(item.label, "New file") {
			t.Fatal("Capture menu should not contain a redundant New file entry")
		}
	}
	if len(u.items) < 2 || u.items[1].label != "Capture" {
		t.Fatalf("Capture menu should begin with the Capture control: %#v", u.items)
	}
}

func TestFolderNavigationAndControllerSettings(t *testing.T) {
	u, ctl := testUI(t)
	u.handle(btnRight) // RIGHT acts as OK: enter Capture folder
	u.handle(btnDown)  // Capture control
	u.handle(btnPress)
	if ctl.Running() {
		t.Error("press on Capture should pause")
	}
	u.handle(btnKey1)
	if !ctl.Running() {
		t.Error("KEY1 should resume")
	}

	u.handle(btnLeft) // back to root
	u.handle(btnDown) // Network folder
	u.handle(btnPress)
	selectMenuItemByLabel(t, u, "Radio")
	u.handle(btnPress)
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
	for i := 0; i < 5; i++ {
		u.handle(btnDown)
	}
	u.handle(btnPress) // Files tab
	if u.title != "Files" {
		t.Fatalf("title = %q, want Files", u.title)
	}
	u.handle(btnDown) // Save As
	u.handle(btnDown) // PCAP files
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
	u.handle(btnDown) // Packets
	if got := u.items[u.sel].value(); got != "1" {
		t.Errorf("saved capture packet count = %q, want 1", got)
	}
	u.handle(btnLeft) // Back to PCAP files
	u.handle(btnLeft) // Back to Files, selection restored to PCAP files
	u.handle(btnDown) // Clear Capture
	u.handle(btnDown) // PCAP usage
	if got, want := u.items[u.sel].value(), formatStorageBytes(func() int64 { info, _ := os.Stat(pcapPath); return info.Size() }()); got != want {
		t.Errorf("PCAP usage = %q, want %q", got, want)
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

func TestFilesTabOwnsFileActionsAndAppearanceHasPaletteIcon(t *testing.T) {
	u, _ := testUI(t)
	if len(u.items) != 7 {
		t.Fatalf("root menu items = %d, want 7", len(u.items))
	}
	if u.items[4].label != "Appearance" || u.items[4].icon() != iconPalette {
		t.Fatalf("Appearance menu icon = %p, want dedicated palette icon %p", u.items[4].icon(), iconPalette)
	}
	if u.items[5].label != "Files" {
		t.Fatalf("root item 6 = %q, want Files", u.items[5].label)
	}

	// The Capture tab keeps recording controls, not file-manager operations.
	u.handle(btnPress)
	for _, item := range u.items {
		if item.label == "Save As" || item.label == "PCAP files" || item.label == "Clear Capture" {
			t.Fatalf("file action %q still appears in Capture", item.label)
		}
	}
	u.handle(btnLeft)

	// Files contains those actions and the moved storage information.
	for i := 0; i < 5; i++ {
		u.handle(btnDown)
	}
	u.handle(btnPress)
	want := map[string]bool{
		"Save As": false, "PCAP files": false, "Clear Capture": false,
		"PCAP usage": false, "Export": false,
	}
	for _, item := range u.items {
		if _, ok := want[item.label]; ok {
			want[item.label] = true
		}
	}
	for label, found := range want {
		if !found {
			t.Errorf("Files tab is missing %q", label)
		}
	}
	for _, item := range u.items {
		if item.label == "Export dir" {
			t.Errorf("Files tab should use the compact Export label, not %q", item.label)
		}
	}
	for _, item := range u.items {
		if item.label == "Open Capture" || item.label == "PCAP dir" {
			t.Errorf("duplicate/hidden storage entry %q should be removed", item.label)
		}
	}

	// System contains startup splash, restart, and shutdown actions.
	u.handle(btnLeft)
	u.handle(btnDown)
	u.handle(btnPress)
	if u.title != "System" || len(u.items) != 5 {
		t.Fatalf("System page should contain Back, Startup splash, Restart, Exit and Power off; title=%q items=%d", u.title, len(u.items))
	}
	if u.items[2].label != "Restart" {
		t.Fatalf("System restart item = %q, want Restart", u.items[2].label)
	}
	if u.items[1].label != "Startup splash" || u.items[1].value() != "ON" {
		t.Fatalf("System splash setting = %q/%q; want Startup splash/ON", u.items[1].label, u.items[1].value())
	}
	u.handle(btnDown)
	u.handle(btnRight)
	if u.items[u.sel].value() != "OFF" {
		t.Fatal("RIGHT should disable the startup splash")
	}
}

func TestFilterItemsNAWithoutRadiotap(t *testing.T) {
	u, ctl := testUI(t)
	ctl.attachSocket(-1, false)
	u.handle(btnDown) // Network
	u.handle(btnDown) // Filters
	u.handle(btnPress)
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
	if ran != 0 || it.value() != "press again" {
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
	u.handle(btnPress)
	save("capture.png")
	u.handle(btnLeft)
	u.handle(btnDown)
	u.handle(btnPress)
	save("radio.png")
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

	for i := 0; i < 3; i++ { // Analyzer is the fourth root item
		u.handle(btnDown)
	}
	u.handle(btnPress)
	if u.title != "Analyzer" {
		t.Fatalf("opened page = %q, want Analyzer", u.title)
	}
	u.handle(btnDown)  // Protocol
	u.handle(btnRight) // ALL -> TCP
	if u.filterMode != "TCP" {
		t.Fatalf("protocol filter = %q, want TCP", u.filterMode)
	}
	u.handle(btnDown) // Matched
	if got := u.items[u.sel].value(); got != "1" {
		t.Fatalf("TCP matched count = %q, want 1", got)
	}
	u.handle(btnDown)  // Packet List
	u.handle(btnPress) // Open the list filtered to TCP
	if u.title != "Packet List" || len(u.items) != 2 || !strings.HasPrefix(u.items[1].label, "HTTP") {
		t.Fatalf("TCP packet list did not filter out DNS: title=%q items=%#v", u.title, u.items)
	}
	u.handle(btnLeft)  // back to Analyzer
	u.handle(btnLeft)  // back to root (selection restored on Analyzer)
	u.handle(btnDown)  // Appearance
	u.handle(btnPress) // Appearance
	u.handle(btnDown)  // Color
	u.handle(btnRight) // Teal -> Green
	if got := ctl.Theme(); got != "Green" {
		t.Fatalf("theme = %q, want Green", got)
	}
	u.handle(btnDown) // Invert colors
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

	u.handle(btnDown) // Network folder
	u.handle(btnPress)
	selectMenuItemByLabel(t, u, "Radio")
	u.handle(btnPress)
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
	for i := 0; i < 6; i++ {
		u.handle(btnDown)
	}
	u.handle(btnPress)
	if u.title != "System" {
		t.Fatalf("opened page = %q, want System", u.title)
	}
	u.handle(btnDown) // Startup splash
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

	u.move(+1)
	u.handle(btnPress)
	if u.title != "Network" {
		t.Fatalf("opened page = %q, want Network", u.title)
	}
	wantItems := []string{"Back", "Interface filter", "Overview", "Devices", "IP & Ethernet", "Traffic", "Radio"}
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
	selectMenuItemByLabel(t, u, "IP & Ethernet")
	u.handle(btnPress)
	for i, want := range []string{"Back", "DHCP", "DNS", "ARP"} {
		if i >= len(u.items) || u.items[i].label != want {
			t.Fatalf("IP & Ethernet item %d = %#v, want %q", i, u.items, want)
		}
	}
	u.handle(btnLeft)
	selectMenuItemByLabel(t, u, "Traffic")
	u.handle(btnPress)
	if len(u.items) != 2 || u.items[1].label != "Connections" {
		t.Fatalf("Traffic folder = %#v, want a Connections entry", u.items)
	}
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
