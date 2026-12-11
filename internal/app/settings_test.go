package app

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestSettingsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "trufflerr.json")
	store := &settingsStore{path: path}
	want := AppSettings{
		Interface: "wlan1",
		Channels:  []int{1, 6, 11},
		DwellMS:   350,
		Filter: FilterConfig{
			DropAck: true, DropRTS: true, DropCTS: false,
			DropBlockAck: true, DropNullData: false, MinDot11Len: 26,
		},
	}
	if err := store.save(want); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := loadSettings(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !loaded.loaded {
		t.Fatal("loaded settings should be marked as present")
	}
	if got := loaded.snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("settings round trip mismatch:\n got %#v\nwant %#v", got, want)
	}
}

func TestRecommendedInterfaceIndex(t *testing.T) {
	ifaces := []wifiInterface{
		{Name: "wlan0", Driver: "brcmfmac"},
		{Name: "wlan1", Driver: "ath9k_htc", IsUSB: true},
		{Name: "wlan2", Driver: "mt76", IsUSB: true},
	}
	if got := recommendedInterfaceIndex(ifaces, "wlan2"); got != 2 {
		t.Fatalf("saved preference index = %d, want 2", got)
	}
	if got := recommendedInterfaceIndex(ifaces, "missing"); got != 1 {
		t.Fatalf("USB default index = %d, want 1", got)
	}
	if got := recommendedInterfaceIndex(ifaces[:1], "missing"); got != 0 {
		t.Fatalf("fallback index = %d, want 0", got)
	}
}

func TestCycleInterfaceRequiresClosedCaptureAndPersistsSelection(t *testing.T) {
	oldRunning := captureRunning.Load()
	defer captureRunning.Store(oldRunning)
	if captureFileOpen() {
		t.Fatal("test requires a closed capture file")
	}
	captureRunning.Store(false)
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	ctl.SetInterfaces([]wifiInterface{{Name: "wlan0"}, {Name: "wlan1"}})

	if !ctl.CycleInterface(1) {
		t.Fatal("expected interface selection to succeed while idle")
	}
	if got := ctl.Interface(); got != "wlan1" {
		t.Fatalf("selected interface = %q, want wlan1", got)
	}
	if got := ctl.Settings().Interface; got != "wlan1" {
		t.Fatalf("saved interface = %q, want wlan1", got)
	}

	if err := openCaptureFile(filepath.Join(t.TempDir(), "active.pcapng")); err != nil {
		t.Fatalf("open capture: %v", err)
	}
	if ctl.CycleInterface(-1) {
		t.Fatal("interface change must be rejected while a capture file is open")
	}
	if _, _, err := closeCaptureFile(); err != nil {
		t.Fatalf("close capture: %v", err)
	}
}

func TestColorThemeIsPersistedAndValidated(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	var changes int
	ctl.SetOnChange(func() { changes++ })
	if !ctl.SetTheme("Amber") {
		t.Fatal("expected Amber theme to be accepted")
	}
	if got := ctl.Settings().Theme; got != "Amber" {
		t.Fatalf("saved theme = %q, want Amber", got)
	}
	if ctl.SetTheme("Compact") {
		t.Fatal("non-color option must not be accepted as a theme")
	}
	if got := ctl.Theme(); got != "Amber" {
		t.Fatalf("invalid theme changed the palette selection to %q", got)
	}
	if changes != 1 {
		t.Fatalf("settings change notifications = %d, want 1", changes)
	}
	applyTheme("Teal") // restore the package-level palette for other tests
}

func TestApplyInitialThemeUsesSavedPaletteForStartup(t *testing.T) {
	t.Cleanup(func() { applyTheme("Teal") })

	applyInitialTheme("Amber")
	if got, want := colTeal, palettes["Amber"].accent; got != want {
		t.Fatalf("startup accent = %#x, want Amber %#x", got, want)
	}
	if got, want := colHeader, palettes["Amber"].header; got != want {
		t.Fatalf("startup header = %#x, want Amber %#x", got, want)
	}

	applyInitialTheme("not-a-theme")
	if got, want := colTeal, palettes["Teal"].accent; got != want {
		t.Fatalf("invalid saved theme accent = %#x, want default Teal %#x", got, want)
	}
}
