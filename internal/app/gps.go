package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"
)

const (
	gpsBaudRate      = 9600
	gpsNoDataTimeout = 15 * time.Second
	gpsStaleTimeout  = 10 * time.Second
	gpsRetryInterval = 3 * time.Second
	gpsReceiverName  = "Serial NMEA receiver"
)

// GPSStatus describes the receiver itself and the current position of this
// Trufflerr device. It deliberately contains no Wi-Fi/AP/capture identifiers.
type GPSStatus struct {
	State          string    `json:"state"`
	Enabled        bool      `json:"enabled"`
	Message        string    `json:"message"`
	Receiver       string    `json:"receiver"`
	Device         string    `json:"device,omitempty"`
	Baud           int       `json:"baud"`
	Connected      bool      `json:"connected"`
	HasFix         bool      `json:"hasFix"`
	FixQuality     int       `json:"fixQuality"`
	Satellites     int       `json:"satellites"`
	HDOP           float64   `json:"hdop"`
	Latitude       float64   `json:"latitude"`
	Longitude      float64   `json:"longitude"`
	AltitudeMeters float64   `json:"altitudeMeters"`
	SpeedKmh       float64   `json:"speedKmh"`
	NMEASentences  uint64    `json:"nmeaSentences"`
	LastMessageAt  time.Time `json:"lastMessageAt,omitempty"`
	LastFixAt      time.Time `json:"lastFixAt,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
}

type gpsMonitor struct {
	lastGGA, lastRMC time.Time
	mu               sync.RWMutex
	status           GPSStatus
	cancel           context.CancelFunc
	done             chan struct{}
}

func newGPSMonitor() *gpsMonitor {
	return &gpsMonitor{status: GPSStatus{
		State:    "NOT_FOUND",
		Enabled:  true,
		Message:  "GPS receiver not detected. Connect a serial NMEA receiver.",
		Receiver: gpsReceiverName,
		Baud:     gpsBaudRate,
	}}
}

func (g *gpsMonitor) Start() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.cancel != nil {
		g.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	g.done = make(chan struct{})
	done := g.done
	g.status.Enabled = true
	g.status.State = "INITIALIZING"
	g.status.Message = "Starting GPS receiver monitor…"
	g.status.Connected = false
	g.status.HasFix = false
	g.status.Device = ""
	g.status.LastError = ""
	g.status.Latitude, g.status.Longitude = 0, 0
	g.status.AltitudeMeters, g.status.SpeedKmh = 0, 0
	g.status.Satellites, g.status.FixQuality = 0, 0
	g.status.HDOP = 0
	g.status.LastMessageAt, g.status.LastFixAt = time.Time{}, time.Time{}
	g.mu.Unlock()
	go func() {
		defer close(done)
		g.run(ctx)
	}()
}

func (g *gpsMonitor) Stop() {
	if g == nil {
		return
	}
	g.mu.Lock()
	cancel, done := g.cancel, g.done
	g.cancel = nil
	g.done = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	g.setStatus(func(s *GPSStatus) {
		s.Enabled = false
		s.State = "DISABLED"
		s.Message = "GPS functions are disabled. The serial receiver is stopped."
		s.Connected, s.HasFix = false, false
		s.Device, s.LastError = "", ""
		s.Latitude, s.Longitude = 0, 0
		s.AltitudeMeters, s.SpeedKmh, s.HDOP = 0, 0, 0
		s.Satellites, s.FixQuality = 0, 0
		s.LastMessageAt, s.LastFixAt = time.Time{}, time.Time{}
	})
}

func (g *gpsMonitor) Snapshot() GPSStatus {
	if g == nil {
		return newGPSMonitor().status
	}
	g.mu.RLock()
	out := g.status
	if time.Since(g.lastGGA) > gpsStaleTimeout {
		out.FixQuality, out.Satellites, out.HDOP, out.AltitudeMeters = 0, 0, 0, 0
	}
	if time.Since(g.lastRMC) > gpsStaleTimeout {
		out.SpeedKmh = 0
	}
	g.mu.RUnlock()
	if out.HasFix && (out.LastFixAt.IsZero() || time.Since(out.LastFixAt) > gpsStaleTimeout) {
		out.HasFix = false
		out.State, out.Message = "STALE", "Position expired. Waiting for a fresh fix."
	}
	if out.Connected && !out.LastMessageAt.IsZero() && time.Since(out.LastMessageAt) > gpsStaleTimeout {
		out.State = "STALE"
		out.Message = "Serial link is open, but NMEA messages stopped. Check the dongle, USB port and power."
		out.HasFix = false
	}
	return out
}

func (g *gpsMonitor) setStatus(update func(*GPSStatus)) {
	g.mu.Lock()
	update(&g.status)
	g.mu.Unlock()
}

func (g *gpsMonitor) run(ctx context.Context) {
	rates, err := gpsBaudRates(os.Getenv("TRUFFLERR_GPS_BAUD"))
	if err != nil {
		g.setStatus(func(s *GPSStatus) { s.State, s.Message, s.LastError = "ERROR", "Invalid GPS baud rate.", err.Error() })
		return
	}
	attempt := 0
	for ctx.Err() == nil {
		device, err := findGPSDevice()
		if err != nil {
			g.setStatus(func(s *GPSStatus) {
				s.State, s.Message, s.LastError = "ERROR", "GPS device configuration is invalid.", err.Error()
				s.Connected, s.HasFix = false, false
			})
			if !waitContext(ctx, gpsRetryInterval) {
				return
			}
			continue
		}
		if device == "" {
			g.setStatus(func(s *GPSStatus) {
				s.State, s.Message = "NOT_FOUND", "GPS receiver not detected. Looking for /dev/ttyUSB*, /dev/ttyACM* and /dev/serial/by-id devices."
				s.Device, s.LastError = "", ""
				s.Connected, s.HasFix = false, false
			})
			if !waitContext(ctx, gpsRetryInterval) {
				return
			}
			continue
		}

		baud := rates[attempt%len(rates)]
		g.setStatus(func(s *GPSStatus) {
			*s = GPSStatus{Enabled: true, Receiver: gpsReceiverName, Baud: baud}
			s.State, s.Message = "INITIALIZING", fmt.Sprintf("Opening serial link at %d baud…", baud)
			s.Device = device
			g.lastGGA, g.lastRMC = time.Time{}, time.Time{}
		})
		file, err := openGPSDevice(ctx, device, baud)
		if err != nil {
			attempt++
			g.setStatus(func(s *GPSStatus) {
				s.State, s.Message, s.LastError = "ERROR", "Dongle was found, but the serial port could not be opened.", err.Error()
				s.Connected, s.HasFix = false, false
			})
			if !waitContext(ctx, gpsRetryInterval) {
				return
			}
			continue
		}

		g.setStatus(func(s *GPSStatus) {
			s.State, s.Message = "WARMING_UP", "Dongle is connected. Waiting for the first NMEA sentence; receiver may be warming up."
			s.Connected, s.HasFix = true, false
			s.Device, s.Baud, s.LastError = device, baud, ""
		})
		err = g.readNMEA(ctx, file, len(rates) > 1)
		_ = file.Close()
		if errors.Is(err, errGPSNoData) {
			attempt++
			g.setStatus(func(s *GPSStatus) {
				s.Connected, s.HasFix = false, false
				s.State, s.Message = "NO_DATA", "No valid NMEA received. Retrying serial connection."
			})
			if len(rates) > 1 {
				continue
			}
			if !waitContext(ctx, gpsRetryInterval) {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			g.setStatus(func(s *GPSStatus) {
				s.State, s.Message, s.LastError = "ERROR", "GPS serial stream ended unexpectedly. Reconnecting…", err.Error()
				s.Connected, s.HasFix = false, false
			})
		} else {
			g.setStatus(func(s *GPSStatus) {
				s.State, s.Message = "DISCONNECTED", "GPS serial link closed. Reconnecting…"
				s.Connected, s.HasFix = false, false
			})
		}
		if !waitContext(ctx, gpsRetryInterval) {
			return
		}
	}
}

// formatGPSDecimal returns signed decimal degrees, the most compact
// representation for the main LCD GPS page.
func formatGPSDecimal(value float64, hasFix bool) string {
	if !hasFix || math.IsNaN(value) || math.IsInf(value, 0) {
		return "NO FIX"
	}
	return fmt.Sprintf("%+.6f", value)
}

// formatGPSDegreesMinutes returns degrees and decimal minutes (DDM).
func formatGPSDegreesMinutes(value float64, latitude bool, hasFix bool) string {
	if !hasFix || math.IsNaN(value) || math.IsInf(value, 0) {
		return "NO FIX"
	}
	limit, degreeWidth := 180.0, 3
	positive, negative := 'E', 'W'
	if latitude {
		limit, degreeWidth = 90, 2
		positive, negative = 'N', 'S'
	}
	if value < -limit || value > limit {
		return "INVALID"
	}
	hemisphere := positive
	if value < 0 {
		hemisphere = negative
	}
	absValue := math.Abs(value)
	degrees := int(math.Floor(absValue))
	minutes := math.Round((absValue-float64(degrees))*60*1000) / 1000
	if minutes >= 60 {
		degrees++
		minutes = 0
	}
	return fmt.Sprintf("%0*d %06.3f'%c", degreeWidth, degrees, minutes, hemisphere)
}

// formatGPSDegreesMinutesSeconds returns degrees, minutes and seconds (DMS).
func formatGPSDegreesMinutesSeconds(value float64, latitude bool, hasFix bool) string {
	if !hasFix || math.IsNaN(value) || math.IsInf(value, 0) {
		return "NO FIX"
	}
	limit, degreeWidth := 180.0, 3
	positive, negative := 'E', 'W'
	if latitude {
		limit, degreeWidth = 90, 2
		positive, negative = 'N', 'S'
	}
	if value < -limit || value > limit {
		return "INVALID"
	}
	hemisphere := positive
	if value < 0 {
		hemisphere = negative
	}
	totalSeconds := math.Round(math.Abs(value)*3600*10) / 10
	degrees := int(totalSeconds / 3600)
	remaining := totalSeconds - float64(degrees*3600)
	minutes := int(remaining / 60)
	seconds := remaining - float64(minutes*60)
	if seconds >= 60 {
		seconds = 0
		minutes++
	}
	if minutes >= 60 {
		minutes = 0
		degrees++
	}
	return fmt.Sprintf("%0*d %02d'%04.1f\"%c", degreeWidth, degrees, minutes, seconds, hemisphere)
}

func waitContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
