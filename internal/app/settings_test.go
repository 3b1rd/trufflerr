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
