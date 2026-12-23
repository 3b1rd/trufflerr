package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"trufflerr/internal/storage"
)

const captureGPSSampleInterval = 5 * time.Second

type captureGPSTrackSample struct {
	Version        int       `json:"version"`
	Timestamp      time.Time `json:"timestamp"`
	FixAt          time.Time `json:"fixAt"`
	Source         string    `json:"source"`
	Receiver       string    `json:"receiver"`
	Device         string    `json:"device,omitempty"`
	Latitude       float64   `json:"latitude"`
	Longitude      float64   `json:"longitude"`
	AltitudeMeters float64   `json:"altitudeMeters"`
	SpeedKmh       float64   `json:"speedKmh"`
	HDOP           float64   `json:"hdop"`
	Satellites     int       `json:"satellites"`
	FixQuality     int       `json:"fixQuality"`
}

var captureGPSProvider struct {
	sync.RWMutex
	monitor    *gpsMonitor
	enabled    bool
	configured bool
}

// setCaptureGPSMonitor binds the active receiver to the capture pipeline.
// A nil monitor cleanly disables geotagging in unit tests and non-GPS setups.
func setCaptureGPSMonitor(monitor *gpsMonitor) {
	captureGPSProvider.Lock()
	captureGPSProvider.monitor = monitor
	if captureGPSProvider.monitor != nil && !captureGPSProvider.configured {
		// New installations default to enabled; explicit OFF survives when
		// the settings/controller toggles it later in the process lifetime.
		captureGPSProvider.enabled = true
	}
	captureGPSProvider.Unlock()
}

func setCaptureGPSGeotagging(enabled bool) {
	captureGPSProvider.Lock()
	captureGPSProvider.enabled = enabled
	captureGPSProvider.configured = true
	captureGPSProvider.Unlock()
}

func gpsGeotaggingEnabled() bool {
	captureGPSProvider.RLock()
	enabled := captureGPSProvider.enabled
	captureGPSProvider.RUnlock()
	return enabled
}

func currentGPSStatus() GPSStatus {
	captureGPSProvider.RLock()
	monitor := captureGPSProvider.monitor
	captureGPSProvider.RUnlock()
	if monitor == nil {
		return newGPSMonitor().Snapshot()
	}
	return monitor.Snapshot()
}

// captureGPSObservation snapshots a fresh GPS fix to annotate a passive
// network sighting with the receiving device's position at observation time.
func captureGPSObservation() *storage.GPSObservation {
	if !gpsGeotaggingEnabled() {
		return nil
	}
	status := currentGPSStatus()
	if !status.HasFix || status.LastFixAt.IsZero() {
		return nil
	}
	return &storage.GPSObservation{
		Latitude: status.Latitude, Longitude: status.Longitude,
		HDOP: status.HDOP, Satellites: status.Satellites,
		FixQuality: status.FixQuality, ObservedAt: time.Now(),
	}
}

// These fields are protected by frameMu, which already serializes writes to
// the active PCAPNG file and capture-file rotation.
var (
	captureGPSTrackFile *os.File
	captureGPSTrackPath string
	captureGPSTrackLast time.Time
)

func beginCaptureGPSTrackLocked(pcapPath string) {
	captureGPSTrackFile = nil
	captureGPSTrackPath = pcapPath + ".gps.jsonl"
	captureGPSTrackLast = time.Time{}
}

// appendCaptureGPSFixLocked appends a small JSONL sidecar sample every five
// seconds while a fresh GPS fix is available. The PCAPNG packet stream itself
// remains byte-for-byte compatible with existing readers.
func appendCaptureGPSFixLocked(at time.Time) error {
	if !gpsGeotaggingEnabled() {
		return nil
	}
	status := currentGPSStatus()
	if !status.HasFix || status.LastFixAt.IsZero() {
		return nil
	}
	if !captureGPSTrackLast.IsZero() && at.Sub(captureGPSTrackLast) < captureGPSSampleInterval {
		return nil
	}
	if captureGPSTrackPath == "" {
		return nil
	}
	if captureGPSTrackFile == nil {
		if err := os.MkdirAll(filepath.Dir(captureGPSTrackPath), 0o755); err != nil {
			return fmt.Errorf("create GPS track directory: %w", err)
		}
		file, err := os.OpenFile(captureGPSTrackPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open GPS sidecar %s: %w", captureGPSTrackPath, err)
		}
		captureGPSTrackFile = file
	}
	sample := captureGPSTrackSample{
		Version: 1, Timestamp: at.UTC(), FixAt: status.LastFixAt.UTC(), Source: "receiver_position",
		Receiver: status.Receiver, Device: status.Device,
		Latitude: status.Latitude, Longitude: status.Longitude,
		AltitudeMeters: status.AltitudeMeters, SpeedKmh: status.SpeedKmh,
		HDOP: status.HDOP, Satellites: status.Satellites, FixQuality: status.FixQuality,
	}
	payload, err := json.Marshal(sample)
	if err != nil {
		return fmt.Errorf("encode GPS sidecar sample: %w", err)
	}
	payload = append(payload, '\n')
	if _, err := captureGPSTrackFile.Write(payload); err != nil {
		return fmt.Errorf("write GPS sidecar sample: %w", err)
	}
	captureGPSTrackLast = at
	return nil
}

func syncCaptureGPSTrackLocked() error {
	if captureGPSTrackFile == nil {
		return nil
	}
	if err := captureGPSTrackFile.Sync(); err != nil {
		return fmt.Errorf("sync GPS sidecar: %w", err)
	}
	return nil
}

func closeCaptureGPSTrackLocked() error {
	if captureGPSTrackFile == nil {
		captureGPSTrackPath = ""
		captureGPSTrackLast = time.Time{}
		return nil
	}
	syncErr := captureGPSTrackFile.Sync()
	closeErr := captureGPSTrackFile.Close()
	captureGPSTrackFile = nil
	captureGPSTrackPath = ""
	captureGPSTrackLast = time.Time{}
	if syncErr != nil {
		return fmt.Errorf("sync GPS sidecar: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close GPS sidecar: %w", closeErr)
	}
	return nil
}

func currentCaptureGPSTrackPath() string {
	frameMu.RLock()
	defer frameMu.RUnlock()
	if captureGPSTrackFile == nil {
		return ""
	}
	return captureGPSTrackPath
}
