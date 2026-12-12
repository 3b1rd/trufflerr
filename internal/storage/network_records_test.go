package storage

import (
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
