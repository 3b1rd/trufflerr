package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDeviceMACSamplingThrottle(t *testing.T) {
	index := &IndexDB{lastDeviceSample: make(map[[6]byte]time.Time)}
	start := time.Now()
	mac := "02:11:22:33:44:55"
	if !index.shouldSampleDeviceMAC(mac, start) {
		t.Fatal("first device observation should be sampled")
	}
	if index.shouldSampleDeviceMAC(mac, start.Add(4*time.Second)) {
		t.Fatal("device observation inside the five-second interval should be skipped")
	}
	if !index.shouldSampleDeviceMAC(mac, start.Add(5*time.Second)) {
		t.Fatal("device observation at the sampling boundary should be accepted")
	}
	if index.shouldSampleDeviceMAC("invalid", start.Add(10*time.Second)) {
		t.Fatal("invalid MAC address should not be sampled")
	}
}

func TestIPv6ObservationPersistence(t *testing.T) {
	index, err := OpenIndexDB(filepath.Join(t.TempDir(), "network.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := index.Close(); err != nil {
			t.Errorf("close index: %v", err)
		}
	})

	first := time.Date(2026, time.December, 12, 12, 0, 0, 0, time.UTC)
	record := IPv6ObservationRecord{
		Kind: "NEIGHBOR ADVERTISEMENT", Address: "fe80::42", MAC: "02:00:00:00:00:42",
		Detail: "target=fe80::42", Interface: "eth0", Count: 1,
		FirstSeen: first, LastSeen: first, PCAPFile: "capture.pcapng",
	}
	if err := index.RecordIPv6Observation(record); err != nil {
		t.Fatal(err)
	}
	record.MAC = "02:00:00:00:00:43"
	record.Detail = "target=fe80::42 updated"
	record.Count = 3
	record.LastSeen = first.Add(time.Minute)
	if err := index.RecordIPv6Observation(record); err != nil {
		t.Fatal(err)
	}
	record.Count = 1
	record.LastSeen = first.Add(2 * time.Minute)
	if err := index.RecordIPv6Observation(record); err != nil {
		t.Fatal(err)
	}

	got, err := index.ListIPv6Observations(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("IPv6 observations = %d, want 1: %+v", len(got), got)
	}
	if got[0].Count != 4 || got[0].MAC != record.MAC || got[0].Detail != record.Detail {
		t.Fatalf("IPv6 observation was not upserted: %+v", got[0])
	}
	if !got[0].FirstSeen.Equal(first) || !got[0].LastSeen.Equal(first.Add(2*time.Minute)) {
		t.Fatalf("IPv6 timestamps = %s / %s", got[0].FirstSeen, got[0].LastSeen)
	}
}
