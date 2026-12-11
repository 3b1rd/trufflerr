package app

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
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
	u.handle(btnDown) // Radio folder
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

func TestSystemStorageFolderShowsFileCountAndUsage(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join("pcapng", "saved.pcapng"), make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}

	u, _ := testUI(t)
	for i := 0; i < 3; i++ {
		u.handle(btnDown)
	}
	u.handle(btnPress) // System folder
	u.handle(btnDown)  // Storage folder
	u.handle(btnPress)
	if u.title != "Storage" {
		t.Fatalf("title = %q, want Storage", u.title)
	}
	u.handle(btnDown) // PCAP files
	if got := u.items[u.sel].value(); got != "1" {
		t.Errorf("PCAP files = %q, want 1", got)
	}
	u.handle(btnDown) // PCAP usage
	if got := u.items[u.sel].value(); got != "2.0 KB" {
		t.Errorf("PCAP usage = %q, want 2.0 KB", got)
	}
}

func TestFilterItemsNAWithoutRadiotap(t *testing.T) {
	u, ctl := testUI(t)
	ctl.attachSocket(-1, false)
	u.handle(btnDown) // Radio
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

	// Selection remains on Save & stop; one DOWN selects New file.
	u.handle(btnDown)  // New file
	u.handle(btnRight) // RIGHT acts as OK
	if !ctl.CaptureFileOpen() || !ctl.Running() {
		t.Fatal("RIGHT should open a new file and resume capture")
	}
	if currentCapturePath() == oldPath {
		t.Fatal("new capture must use a different file")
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
		{"pcapng/20261211_152712.pcapng", "15:27"},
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
	u.handle(btnRight) // Start Capture.
	if !ctl.Running() || !ctl.CaptureFileOpen() {
		t.Fatal("Capture menu action should create a file and start recording")
	}

	ctl.SetRunning(false)
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatalf("close test capture: %v", err)
	}
}
