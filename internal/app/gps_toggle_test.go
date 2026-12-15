package app

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGPSFeatureToggleStopsReceiverAndRestoresGeotagPreference(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	setCaptureGPSMonitor(ctl.gps)
	setCaptureGPSGeotagging(false)
	t.Cleanup(func() {
		ctl.SetGPSEnabled(false)
		setCaptureGPSGeotagging(false)
		setCaptureGPSMonitor(nil)
	})

	ctl.SetGPSGeotaggingEnabled(true)
	if !gpsGeotaggingEnabled() {
		t.Fatal("geotagging should be effective while GPS is enabled")
	}
	if !ctl.SetGPSEnabled(false) {
		t.Fatal("disabling GPS should report a change")
	}
	if ctl.GPSEnabled() || ctl.Settings().GPSEnabled {
		t.Fatal("GPS enabled state was not switched off")
	}
	if gpsGeotaggingEnabled() {
		t.Fatal("GPS OFF must suspend geotag writes")
	}
	if status := ctl.GPSStatus(); status.Enabled || status.State != "DISABLED" || status.HasFix {
		t.Fatalf("GPS OFF status = %+v", status)
	}
	if !ctl.GPSGeotaggingEnabled() {
		t.Fatal("GPS OFF must preserve the separate geotagging preference")
	}

	if !ctl.SetGPSEnabled(true) {
		t.Fatal("re-enabling GPS should report a change")
	}
	if !ctl.GPSEnabled() || !ctl.GPSStatus().Enabled {
		t.Fatal("GPS receiver monitor did not return to enabled state")
	}
	if !gpsGeotaggingEnabled() {
		t.Fatal("re-enabling GPS should restore the saved geotagging preference")
	}
}

func TestGPSFeatureTogglePersistsThroughControllerSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trufflerr.json")
	store, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	t.Cleanup(func() { setCaptureGPSGeotagging(false); ctl.SetGPSEnabled(false) })
	ctl.SetOnChange(func() {
		if err := store.save(ctl.Settings()); err != nil {
			t.Errorf("persist settings: %v", err)
		}
	})
	ctl.SetGPSEnabled(false)
	reloaded, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.snapshot().GPSEnabled {
		t.Fatal("GPS OFF choice did not persist")
	}
	if !reloaded.snapshot().GPSGeotaggingEnabled {
		t.Fatal("GPS OFF unexpectedly changed geotagging preference")
	}
}
