package app

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureGPSTrackWritesJSONLAtSamplingInterval(t *testing.T) {
	monitor := newGPSMonitor()
	monitor.processNMEALine("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	setCaptureGPSGeotagging(true)
	setCaptureGPSMonitor(monitor)
	t.Cleanup(func() {
		frameMu.Lock()
		_ = closeCaptureGPSTrackLocked()
		frameMu.Unlock()
		setCaptureGPSMonitor(nil)
	})

	capturePath := filepath.Join(t.TempDir(), "track.pcapng")
	frameMu.Lock()
	beginCaptureGPSTrackLocked(capturePath)
	start := time.Now()
	if err := appendCaptureGPSFixLocked(start); err != nil {
		frameMu.Unlock()
		t.Fatalf("write first sample: %v", err)
	}
	if err := appendCaptureGPSFixLocked(start.Add(time.Second)); err != nil {
		frameMu.Unlock()
		t.Fatalf("write throttled sample: %v", err)
	}
	if err := appendCaptureGPSFixLocked(start.Add(captureGPSSampleInterval)); err != nil {
		frameMu.Unlock()
		t.Fatalf("write second sample: %v", err)
	}
	if err := closeCaptureGPSTrackLocked(); err != nil {
		frameMu.Unlock()
		t.Fatalf("close track: %v", err)
	}
	frameMu.Unlock()

	sidecar := capturePath + ".gps.jsonl"
	file, err := os.Open(sidecar)
	if err != nil {
		t.Fatalf("open sidecar: %v", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	var count int
	for scanner.Scan() {
		var sample captureGPSTrackSample
		if err := json.Unmarshal(scanner.Bytes(), &sample); err != nil {
			t.Fatalf("decode GPS sample: %v", err)
		}
		if sample.FixAt.IsZero() || sample.Version != 1 || sample.Source != "receiver_position" || sample.Latitude < 48.1 || sample.Longitude < 11.5 {
			t.Fatalf("unexpected GPS sample: %#v", sample)
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan GPS sidecar: %v", err)
	}
	if count != 2 {
		t.Fatalf("GPS sidecar samples = %d, want 2", count)
	}
}

func TestCaptureGPSGeotaggingCanBeDisabled(t *testing.T) {
	monitor := newGPSMonitor()
	monitor.processNMEALine("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	setCaptureGPSMonitor(monitor)
	setCaptureGPSGeotagging(false)
	t.Cleanup(func() { setCaptureGPSGeotagging(true); setCaptureGPSMonitor(nil) })
	if got := captureGPSObservation(); got != nil {
		t.Fatalf("captureGPSObservation = %#v while disabled, want nil", got)
	}
}
