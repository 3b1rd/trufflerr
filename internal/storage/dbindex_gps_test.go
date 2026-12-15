package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestNetworkGPSObservationsAreStoredAndRateLimited(t *testing.T) {
	index, err := OpenIndexDB(filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatalf("open index: %v", err)
	}
	defer index.Close()

	bssid := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	base := time.Now().Add(-time.Minute).Round(time.Second)
	first := &GPSObservation{
		Latitude: 48.1173, Longitude: 11.5166667, HDOP: 0.9,
		Satellites: 8, FixQuality: 1, ObservedAt: base,
	}
	index.RecordNetworkSighting(bssid, "lab-ap", "Example Networks", 6, -51, "one.pcapng", first)

	tooSoon := *first
	tooSoon.Latitude = 48.2
	tooSoon.ObservedAt = base.Add(5 * time.Second)
	index.RecordNetworkSighting(bssid, "lab-ap", "Example Networks", 6, -53, "one.pcapng", &tooSoon)

	later := *first
	later.Latitude = 48.3
	later.Longitude = 11.6
	later.ObservedAt = base.Add(11 * time.Second)
	index.RecordNetworkSighting(bssid, "lab-ap", "Example Networks", 6, -55, "one.pcapng", &later)

	observations := index.ListNetworkGPSObservations(20)
	if len(observations) != 2 {
		t.Fatalf("GPS observations = %d, want 2: %#v", len(observations), observations)
	}
	if observations[0].BSSID != "02:11:22:33:44:55" || observations[0].Latitude != later.Latitude {
		t.Fatalf("latest GPS observation = %#v", observations[0])
	}
	if observations[1].Latitude != first.Latitude || observations[1].SSID != "lab-ap" || observations[1].Vendor != "Example Networks" {
		t.Fatalf("first GPS observation = %#v", observations[1])
	}
}

func TestNetworkGPSObservationRejectsNoPosition(t *testing.T) {
	index, err := OpenIndexDB(filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatalf("open index: %v", err)
	}
	defer index.Close()
	bssid := [6]byte{0x02, 0, 0, 0, 0, 1}
	invalid := &GPSObservation{Latitude: 0, Longitude: 0, ObservedAt: time.Now()}
	index.RecordNetworkSighting(bssid, "test", "vendor", 1, -60, "capture.pcapng", invalid)
	if observations := index.ListNetworkGPSObservations(10); len(observations) != 0 {
		t.Fatalf("unexpected observations for 0,0 fix: %#v", observations)
	}
}

func TestDeleteGPSObservationsForCapture(t *testing.T) {
	index, err := OpenIndexDB(filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatalf("open index: %v", err)
	}
	defer index.Close()
	bssid := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	point := &GPSObservation{Latitude: 51.5, Longitude: -0.12, ObservedAt: time.Now(), Satellites: 7}
	index.RecordNetworkSighting(bssid, "lab", "Vendor", 11, -47, "pcapng/session.pcapng", point)
	if got := len(index.ListNetworkGPSObservations(10)); got != 1 {
		t.Fatalf("observations before delete = %d, want 1", got)
	}
	if err := index.DeleteGPSObservationsForCapture("pcapng/session.pcapng"); err != nil {
		t.Fatalf("delete observations: %v", err)
	}
	if got := len(index.ListNetworkGPSObservations(10)); got != 0 {
		t.Fatalf("observations after delete = %d, want 0", got)
	}
}
