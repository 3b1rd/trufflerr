package app

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSettingsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "trufflerr.json")
	store := &settingsStore{path: path}
	want := AppSettings{
		Interface:                 "wlan1",
		InterfaceType:             interfaceKindWiFi,
		Rotation:                  90,
		InvertColors:              true,
		SplashEnabled:             false,
		SkipInterfaceSelectorOnce: true,
		Channels:                  []int{1, 6, 11},
		DwellMS:                   350,
		Brightness:                60,
		Monochrome:                true,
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

func TestLegacySettingsDefaultSplashEnabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	if err := os.WriteFile(path, []byte(`{"interface":"wlan0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if !store.snapshot().SplashEnabled {
		t.Fatal("legacy settings without splash_enabled should keep the new splash enabled by default")
	}
	if !store.snapshot().GPSGeotaggingEnabled {
		t.Fatal("legacy settings without gps_geotagging_enabled should default to geotagging enabled")
	}
	if !store.snapshot().GPSEnabled {
		t.Fatal("legacy settings without gps_enabled should default GPS functions to enabled")
	}
	if got, want := store.snapshot().Brightness, lcdBrightnessMax; got != want {
		t.Fatalf("legacy settings brightness = %d, want default %d", got, want)
	}
	if store.snapshot().Monochrome {
		t.Fatal("legacy settings without monochrome should keep monochrome disabled")
	}
}

func TestLegacyColorIntensitySettingIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	if err := os.WriteFile(path, []byte(`{"color_intensity":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if store.snapshot().Monochrome {
		t.Fatal("legacy color intensity must not implicitly enable monochrome")
	}
}

func TestMonochromeSettingLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	if err := os.WriteFile(path, []byte(`{"monochrome":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if !store.snapshot().Monochrome {
		t.Fatal("saved monochrome setting should be enabled")
	}
}

func TestSettingsBrightnessIsClamped(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want int
	}{
		{name: "below minimum", json: `{"brightness":1}`, want: lcdBrightnessMin},
		{name: "rounded to step", json: `{"brightness":67}`, want: 60},
		{name: "above maximum", json: `{"brightness":120}`, want: lcdBrightnessMax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trufflerr.json")
			if err := os.WriteFile(path, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := loadSettings(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := store.snapshot().Brightness; got != tc.want {
				t.Fatalf("brightness = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestConsumeInterfaceSelectorSkipOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	store := &settingsStore{path: path}
	want := AppSettings{Interface: "eth0", InterfaceType: interfaceKindEthernet, SplashEnabled: true, SkipInterfaceSelectorOnce: true}
	if err := store.save(want); err != nil {
		t.Fatal(err)
	}
	consumed, err := store.consumeInterfaceSelectorSkip()
	if err != nil {
		t.Fatal(err)
	}
	if !consumed {
		t.Fatal("one-time selector skip was not consumed")
	}
	if store.snapshot().SkipInterfaceSelectorOnce {
		t.Fatal("one-time selector skip should be cleared after consumption")
	}
	consumed, err = store.consumeInterfaceSelectorSkip()
	if err != nil || consumed {
		t.Fatalf("second consume = %v, %v; want false, nil", consumed, err)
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
	mixed := []wifiInterface{
		{Name: "eth0", Kind: interfaceKindEthernet},
		{Name: "wlan0", Kind: interfaceKindWiFi},
	}
	if got := recommendedInterfaceIndex(mixed, "missing"); got != 1 {
		t.Fatalf("mixed default index = %d, want Wi-Fi at 1", got)
	}
	if got := recommendedInterfaceIndex(mixed, "eth0"); got != 0 {
		t.Fatalf("saved Ethernet preference index = %d, want 0", got)
	}
	if got := startupDefaultInterfaceIndex(mixed, "eth0"); got != 1 {
		t.Fatalf("startup timeout should ignore saved Ethernet and prefer Wi-Fi, got index %d", got)
	}
	if got := startupDefaultInterfaceIndex(mixed, "wlan0"); got != 1 {
		t.Fatalf("startup timeout should retain saved Wi-Fi, got index %d", got)
	}
	ethernetOnly := []wifiInterface{
		{Name: "eth0", Kind: interfaceKindEthernet},
		{Name: "usb0", Kind: interfaceKindEthernet, IsUSB: true},
	}
	if got := recommendedInterfaceIndex(ethernetOnly, "missing"); got != 1 {
		t.Fatalf("Ethernet-only default index = %d, want USB Ethernet at 1", got)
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

func TestControllerMonochromePersistsAndTracksThemeChanges(t *testing.T) {
	t.Cleanup(func() { applyTheme("Teal") })
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	var changes int
	ctl.SetOnChange(func() { changes++ })
	if ctl.Monochrome() {
		t.Fatal("monochrome should be disabled by default")
	}
	if !ctl.SetMonochrome(true) {
		t.Fatal("expected monochrome to be enabled")
	}
	if !ctl.Monochrome() || !ctl.Settings().Monochrome {
		t.Fatal("monochrome should be enabled and persisted")
	}
	if got, want := colTeal, rgb565(255, 255, 255); got != want {
		t.Fatalf("monochrome accent = %#x, want white %#x", got, want)
	}
	if got, want := colTealDim, rgb565(255, 255, 255); got != want {
		t.Fatalf("monochrome muted accent = %#x, want white %#x", got, want)
	}
	if got, want := colSel, rgb565(24, 24, 24); got != want {
		t.Fatalf("monochrome selection = %#x, want neutral gray %#x", got, want)
	}
	if got, want := colHeader, rgb565(12, 12, 12); got != want {
		t.Fatalf("monochrome header = %#x, want neutral dark gray %#x", got, want)
	}
	ctl.SetTheme("Blue")
	if got, want := colTeal, rgb565(255, 255, 255); got != want {
		t.Fatalf("theme change should retain monochrome: got %#x want %#x", got, want)
	}
	if !ctl.SetMonochrome(false) {
		t.Fatal("expected monochrome to be disabled")
	}
	if got, want := colTeal, palettes["Blue"].accent; got != want {
		t.Fatalf("disabling monochrome should restore palette: got %#x want %#x", got, want)
	}
	if !ctl.SetInvertColors(true) {
		t.Fatal("expected color inversion to be enabled")
	}
	wantInverted := ^palettes["Blue"].accent
	if got := colTeal; got != wantInverted {
		t.Fatalf("inverted accent = %#x, want %#x", got, wantInverted)
	}
	if changes != 4 {
		t.Fatalf("settings change notifications = %d, want 4", changes)
	}
}

func TestApplyInitialAppearanceIncludesSavedMonochrome(t *testing.T) {
	t.Cleanup(func() { applyTheme("Teal") })
	applyInitialAppearance("Amber", false, true)
	if got, want := colTeal, rgb565(255, 255, 255); got != want {
		t.Fatalf("startup monochrome accent = %#x, want white %#x", got, want)
	}
	if got, want := colSel, rgb565(24, 24, 24); got != want {
		t.Fatalf("startup monochrome selection = %#x, want neutral gray %#x", got, want)
	}
	applyInitialAppearance("Amber", false, false)
	if got, want := colTeal, palettes["Amber"].accent; got != want {
		t.Fatalf("startup color accent = %#x, want %#x", got, want)
	}
}

func TestControllerInvertColorsPersistsAndTracksThemeChanges(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	var changes int
	ctl.SetOnChange(func() { changes++ })
	if !ctl.SetTheme("Amber") {
		t.Fatal("expected Amber theme to be accepted")
	}
	if !ctl.SetInvertColors(true) {
		t.Fatal("expected color inversion to be enabled")
	}
	if !ctl.InvertColors() || !ctl.Settings().InvertColors {
		t.Fatal("color inversion should be enabled and persisted")
	}
	if got, want := colBG, ^palettes["Amber"].bg; got != want {
		t.Fatalf("inverted background = %#x, want %#x", got, want)
	}
	if got, want := colTeal, ^palettes["Amber"].accent; got != want {
		t.Fatalf("inverted accent = %#x, want %#x", got, want)
	}
	ctl.SetTheme("Blue")
	if got, want := colTeal, ^palettes["Blue"].accent; got != want {
		t.Fatalf("theme change should retain inversion: got %#x want %#x", got, want)
	}
	if !ctl.SetInvertColors(false) {
		t.Fatal("expected color inversion to be disabled")
	}
	if got, want := colBG, palettes["Blue"].bg; got != want {
		t.Fatalf("normal background = %#x, want %#x", got, want)
	}
	if changes != 4 {
		t.Fatalf("settings change notifications = %d, want 4", changes)
	}
	applyTheme("Teal")
}

func TestApplyInitialAppearanceIncludesSavedInversion(t *testing.T) {
	t.Cleanup(func() { applyTheme("Teal") })
	applyInitialAppearance("Green", true, false)
	if got, want := colBG, ^palettes["Green"].bg; got != want {
		t.Fatalf("startup background = %#x, want inverted Green %#x", got, want)
	}
	if got, want := colTealDim, ^palettes["Green"].muted; got != want {
		t.Fatalf("startup muted accent = %#x, want %#x", got, want)
	}
}

func TestControllerSplashSettingPersists(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	if !ctl.SplashEnabled() {
		t.Fatal("startup splash should be enabled by default")
	}
	var changes int
	ctl.SetOnChange(func() { changes++ })
	if !ctl.SetSplashEnabled(false) {
		t.Fatal("expected splash setting to change")
	}
	if ctl.Settings().SplashEnabled {
		t.Fatal("splash setting should be persisted as disabled")
	}
	if ctl.SetSplashEnabled(false) {
		t.Fatal("setting an unchanged splash value should report no change")
	}
	if changes != 1 {
		t.Fatalf("settings change notifications = %d, want 1", changes)
	}
}

func TestControllerBrightnessClampsAndPersists(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	var changes int
	var applied int
	ctl.SetOnChange(func() { changes++ })
	ctl.SetOnBrightnessChange(func(percent int) error {
		applied = percent
		return nil
	})
	if got, want := ctl.Brightness(), lcdBrightnessMax; got != want {
		t.Fatalf("default brightness = %d, want %d", got, want)
	}
	if !ctl.SetBrightness(30) {
		t.Fatal("expected brightness to change")
	}
	if got, want := ctl.Settings().Brightness, 30; got != want {
		t.Fatalf("saved brightness = %d, want %d", got, want)
	}
	if applied != 30 {
		t.Fatalf("hardware brightness = %d, want 30", applied)
	}
	if got := ctl.AdjustBrightness(-10); got != lcdBrightnessMin {
		t.Fatalf("brightness lower clamp = %d, want %d", got, lcdBrightnessMin)
	}
	if got := ctl.AdjustBrightness(-1); got != lcdBrightnessMin {
		t.Fatalf("brightness fell below minimum: %d", got)
	}
	if got := ctl.AdjustBrightness(20); got != lcdBrightnessMax {
		t.Fatalf("brightness upper clamp = %d, want %d", got, lcdBrightnessMax)
	}
	if changes != 3 {
		t.Fatalf("settings change notifications = %d, want 3", changes)
	}
}

func TestControllerRotationCyclesAndPersists(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	var changes int
	ctl.SetOnChange(func() { changes++ })
	if got := ctl.CycleRotation(1); got != 90 {
		t.Fatalf("first rotation = %d, want 90", got)
	}
	if got := ctl.CycleRotation(1); got != 180 {
		t.Fatalf("second rotation = %d, want 180", got)
	}
	if got := ctl.CycleRotation(-1); got != 90 {
		t.Fatalf("reverse rotation = %d, want 90", got)
	}
	if got := ctl.Settings().Rotation; got != 90 {
		t.Fatalf("saved rotation = %d, want 90", got)
	}
	if changes != 3 {
		t.Fatalf("settings changes = %d, want 3", changes)
	}
	ctl.SetRotation(45)
	if got := ctl.Rotation(); got != 0 {
		t.Fatalf("invalid rotation normalized to %d, want 0", got)
	}
}

func TestPendingInterfaceChangeBlocksNewCapture(t *testing.T) {
	oldRunning := captureRunning.Load()
	defer captureRunning.Store(oldRunning)
	captureRunning.Store(false)
	if captureFileOpen() {
		t.Fatal("test requires a closed capture file")
	}
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	ctl.SetInterfaces([]wifiInterface{
		{Name: "wlan0", Kind: interfaceKindWiFi},
		{Name: "eth0", Kind: interfaceKindEthernet},
	})
	if !ctl.CycleInterface(1) {
		t.Fatal("expected interface selection to succeed")
	}
	if _, err := ctl.StartNewFile(); err == nil {
		t.Fatal("new capture must be blocked until the interface change is applied by service restart")
	}
	if captureFileOpen() {
		t.Fatal("capture file should remain closed")
	}
}

func TestCycleInterfaceStoresInterfaceKind(t *testing.T) {
	oldRunning := captureRunning.Load()
	defer captureRunning.Store(oldRunning)
	captureRunning.Store(false)
	if captureFileOpen() {
		t.Fatal("test requires a closed capture file")
	}
	ctl := newController("wlan0", []int{1, 6, 11}, 300000000, FilterConfig{})
	ctl.SetInterfaces([]wifiInterface{
		{Name: "wlan0", Kind: interfaceKindWiFi},
		{Name: "eth0", Kind: interfaceKindEthernet},
	})
	if !ctl.CycleInterface(1) {
		t.Fatal("expected cross-type interface selection")
	}
	settings := ctl.Settings()
	if settings.Interface != "eth0" || settings.InterfaceType != interfaceKindEthernet {
		t.Fatalf("selected interface settings = %#v, want eth0/ethernet", settings)
	}
	if ctl.InterfaceKind() != interfaceKindWiFi {
		t.Fatalf("active interface kind changed before restart: %q", ctl.InterfaceKind())
	}
}

func TestEthernetInterfaceDiscoveryFromSysfs(t *testing.T) {
	root := t.TempDir()
	for name, linkType := range map[string]string{"eth0": "1\n", "lo": "772\n", "can0": "280\n", "veth0": "1\n", "wlan0": "1\n"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "type"), []byte(linkType), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "wlan0", "phy80211"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := discoverEthernetInterfacesAt(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "eth0" || got[1].Name != "veth0" {
		t.Fatalf("discovered Ethernet interfaces = %#v, want eth0 and veth0", got)
	}
	for _, iface := range got {
		if iface.Kind != interfaceKindEthernet {
			t.Errorf("interface %s kind = %q, want ethernet", iface.Name, iface.Kind)
		}
	}
}

func TestGPSFeatureEnabledSettingPersistsOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	store, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := store.snapshot()
	settings.GPSEnabled = false
	if err := store.save(settings); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.snapshot().GPSEnabled {
		t.Fatal("gps_enabled=false was not preserved across reload")
	}
	if !reloaded.snapshot().GPSGeotaggingEnabled {
		t.Fatal("turning GPS functions off must not erase the separate geotagging preference")
	}
}
