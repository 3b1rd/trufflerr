package app

import (
	"math"
	"testing"
)

func TestParseNMEACoordinate(t *testing.T) {
	tests := []struct {
		raw, hemisphere string
		latitude        bool
		want            float64
	}{
		{"4807.038", "N", true, 48.1173},
		{"01131.000", "E", false, 11.5166666667},
		{"3450.000", "S", true, -34.8333333333},
		{"05822.000", "W", false, -58.3666666667},
	}
	for _, tt := range tests {
		got, err := parseNMEACoordinate(tt.raw, tt.hemisphere, tt.latitude)
		if err != nil {
			t.Fatalf("parse %s %s: %v", tt.raw, tt.hemisphere, err)
		}
		if math.Abs(got-tt.want) > 1e-7 {
			t.Errorf("parse %s %s = %.10f, want %.10f", tt.raw, tt.hemisphere, got, tt.want)
		}
	}
}

func TestParseNMEACoordinateRejectsInvalidInput(t *testing.T) {
	for _, tt := range []struct {
		raw, hemi string
		lat       bool
	}{
		{"bad", "N", true}, {"1260.000", "N", true}, {"9100.000", "N", true}, {"01131.000", "Q", false},
	} {
		if _, err := parseNMEACoordinate(tt.raw, tt.hemi, tt.lat); err == nil {
			t.Errorf("expected %q %q to be rejected", tt.raw, tt.hemi)
		}
	}
}

func TestValidNMEAChecksum(t *testing.T) {
	if !validNMEAChecksum("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47") {
		t.Fatal("valid NMEA checksum rejected")
	}
	if validNMEAChecksum("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00") {
		t.Fatal("invalid NMEA checksum accepted")
	}
}

func TestGPSMonitorProcessesGGA(t *testing.T) {
	gps := newGPSMonitor()
	gps.processNMEALine("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	status := gps.Snapshot()
	if !status.HasFix || status.State != "FIX" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if math.Abs(status.Latitude-48.1173) > 1e-7 || math.Abs(status.Longitude-11.5166666667) > 1e-7 {
		t.Fatalf("unexpected coordinates: %+v", status)
	}
	if status.Satellites != 8 {
		t.Fatalf("satellites = %d, want 8", status.Satellites)
	}
}

func TestGPSMonitorProcessesNoFix(t *testing.T) {
	gps := newGPSMonitor()
	gps.processNMEALine("$GPGGA,123519,,,,,0,00,99.9,,,,,,,")
	status := gps.Snapshot()
	if status.HasFix || status.State != "SEARCHING" {
		t.Fatalf("unexpected no-fix status: %+v", status)
	}
}

func TestGPSCoordinateFormats(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"latitude decimal degrees", formatGPSDecimal(48.1173, true), "+48.117300"},
		{"longitude decimal degrees", formatGPSDecimal(-11.5166667, true), "-11.516667"},
		{"latitude decimal minutes", formatGPSDegreesMinutes(48.1173, true, true), "48 07.038'N"},
		{"longitude decimal minutes", formatGPSDegreesMinutes(11.5166667, false, true), "011 31.000'E"},
		{"latitude degrees minutes seconds", formatGPSDegreesMinutesSeconds(48.1173, true, true), `48 07'02.3"N`},
		{"longitude degrees minutes seconds", formatGPSDegreesMinutesSeconds(11.5166667, false, true), `011 31'00.0"E`},
		{"south latitude", formatGPSDegreesMinutes(-34.8333333, true, true), "34 50.000'S"},
		{"west longitude", formatGPSDegreesMinutes(-58.3666667, false, true), "058 22.000'W"},
		{"no fix", formatGPSDecimal(48.1, false), "NO FIX"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("got %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestGPSMenuSummary(t *testing.T) {
	tests := []struct {
		state string
		sats  int
		want  string
	}{
		{"NOT_FOUND", 0, "NO DONGLE"},
		{"DISABLED", 0, "GPS OFF"},
		{"INITIALIZING", 0, "INIT..."},
		{"WARMING_UP", 0, "WARM UP"},
		{"SEARCHING", 0, "SEARCHING"},
		{"SEARCHING", 4, "SEARCH 4 SAT"},
		{"WEAK_FIX", 5, "WEAK 5 SAT"},
		{"FIX", 8, "FIX 8 SAT"},
		{"NO_DATA", 0, "NO DATA"},
		{"STALE", 0, "STALE"},
		{"ERROR", 0, "ERROR"},
	}
	for _, tt := range tests {
		if got := gpsMenuSummary(GPSStatus{State: tt.state, Satellites: tt.sats}); got != tt.want {
			t.Errorf("%s summary = %q, want %q", tt.state, got, tt.want)
		}
	}
}

func TestGPSMonitorStopClearsPositionAndReportsDisabled(t *testing.T) {
	gps := newGPSMonitor()
	gps.processNMEALine("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	if !gps.Snapshot().HasFix {
		t.Fatal("test setup did not produce a GPS fix")
	}
	gps.Stop()
	status := gps.Snapshot()
	if status.Enabled || status.State != "DISABLED" || status.HasFix || status.Connected {
		t.Fatalf("stopped GPS status = %+v, want disabled and without a stale fix", status)
	}
	if status.Latitude != 0 || status.Longitude != 0 {
		t.Fatalf("disabled GPS retained coordinates: %.6f, %.6f", status.Latitude, status.Longitude)
	}
}
