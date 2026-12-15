package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	gpsBaudRate      = 9600
	gpsNoDataTimeout = 15 * time.Second
	gpsStaleTimeout  = 10 * time.Second
	gpsRetryInterval = 3 * time.Second
	gpsReceiverName  = "u-blox 7 / VK-172 compatible"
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
	mu     sync.RWMutex
	status GPSStatus
	cancel context.CancelFunc
	done   chan struct{}
}

func newGPSMonitor() *gpsMonitor {
	return &gpsMonitor{status: GPSStatus{
		State:    "NOT_FOUND",
		Enabled:  true,
		Message:  "GPS receiver not detected. Connect the VK-172 dongle.",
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
	g.mu.RUnlock()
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

		g.setStatus(func(s *GPSStatus) {
			s.State, s.Message = "INITIALIZING", "GPS dongle detected. Opening serial link at 9600 baud…"
			s.Device, s.LastError = device, ""
			s.Connected, s.HasFix = false, false
			s.FixQuality, s.Satellites, s.HDOP = 0, 0, 0
			s.NMEASentences, s.LastMessageAt = 0, time.Time{}
		})
		file, err := openGPSDevice(ctx, device)
		if err != nil {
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
			s.Device, s.Baud, s.LastError = device, gpsBaudRate, ""
		})
		err = g.readNMEA(ctx, file)
		_ = file.Close()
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

func findGPSDevice() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("TRUFFLERR_GPS_DEVICE")); configured != "" {
		info, err := os.Stat(configured)
		if err != nil {
			return "", fmt.Errorf("TRUFFLERR_GPS_DEVICE=%q: %w", configured, err)
		}
		if info.Mode()&os.ModeDevice == 0 {
			return "", fmt.Errorf("TRUFFLERR_GPS_DEVICE=%q is not a device node", configured)
		}
		return configured, nil
	}
	var candidates []string
	if entries, err := os.ReadDir("/dev/serial/by-id"); err == nil {
		for _, entry := range entries {
			path := filepath.Join("/dev/serial/by-id", entry.Name())
			if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeDevice != 0 {
				candidates = append(candidates, path)
			}
		}
	}
	for _, pattern := range []string{"/dev/ttyACM*", "/dev/ttyUSB*"} {
		paths, _ := filepath.Glob(pattern)
		for _, path := range paths {
			if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeDevice != 0 {
				candidates = append(candidates, path)
			}
		}
	}
	sort.Strings(candidates)
	if len(candidates) == 0 {
		return "", nil
	}
	return candidates[0], nil
}

func openGPSDevice(ctx context.Context, device string) (*os.File, error) {
	// VK-172/u-blox 7 receivers normally emit NMEA at 9600 8N1. stty is
	// available on the target Linux image and avoids a new serial dependency.
	cmd := exec.CommandContext(ctx, "stty", "-F", device, strconv.Itoa(gpsBaudRate), "raw", "-echo")
	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("configure %s with stty: %w (%s)", device, err, strings.TrimSpace(string(output)))
	}
	file, err := os.OpenFile(device, os.O_RDONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", device, err)
	}
	return file, nil
}

func (g *gpsMonitor) readNMEA(ctx context.Context, file *os.File) error {
	var line []byte
	openedAt := time.Now()
	buffer := []byte{0}
	fd := int(file.Fd())
	for ctx.Err() == nil {
		pollFD := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(pollFD, 1000)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("poll GPS serial device: %w", err)
		}
		if ready == 0 {
			if time.Since(openedAt) > gpsNoDataTimeout {
				g.setStatus(func(s *GPSStatus) {
					if s.NMEASentences == 0 {
						s.State = "NO_DATA"
						s.Message = "USB serial port is open, but the dongle has sent no NMEA data. Check receiver power, cable and port selection."
					}
				})
			}
			continue
		}
		if pollFD[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return fmt.Errorf("GPS serial device reported poll flags 0x%x", pollFD[0].Revents)
		}
		n, err := unix.Read(fd, buffer)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			return fmt.Errorf("read GPS serial device: %w", err)
		}
		if n == 0 {
			return io.EOF
		}
		if buffer[0] == '\n' {
			g.processNMEALine(strings.TrimSpace(string(line)))
			line = line[:0]
			continue
		}
		if buffer[0] != '\r' {
			if len(line) < 256 {
				line = append(line, buffer[0])
			} else {
				line = line[:0]
			}
		}
	}
	return ctx.Err()
}

func (g *gpsMonitor) processNMEALine(line string) {
	if !strings.HasPrefix(line, "$") {
		return
	}
	if !validNMEAChecksum(line) {
		return
	}
	body := strings.TrimPrefix(line, "$")
	if star := strings.IndexByte(body, '*'); star >= 0 {
		body = body[:star]
	}
	fields := strings.Split(body, ",")
	if len(fields) == 0 {
		return
	}
	now := time.Now()
	g.setStatus(func(s *GPSStatus) {
		s.NMEASentences++
		s.LastMessageAt = now
		s.LastError = ""
		if s.State == "NO_DATA" || s.State == "STALE" {
			s.State = "SEARCHING"
		}
		s.Message = "NMEA data received; waiting for a valid satellite fix."
		switch {
		case strings.HasSuffix(fields[0], "GGA") && len(fields) >= 10:
			quality, _ := strconv.Atoi(fields[6])
			sats, _ := strconv.Atoi(fields[7])
			hdop, _ := strconv.ParseFloat(fields[8], 64)
			altitude, _ := strconv.ParseFloat(fields[9], 64)
			s.FixQuality, s.Satellites, s.HDOP = quality, sats, hdop
			s.AltitudeMeters = altitude
			if quality > 0 {
				lat, latErr := parseNMEACoordinate(fields[2], fields[3], true)
				lon, lonErr := parseNMEACoordinate(fields[4], fields[5], false)
				if latErr == nil && lonErr == nil {
					s.Latitude, s.Longitude = lat, lon
					s.HasFix, s.LastFixAt = true, now
					if sats < 4 || (hdop > 0 && hdop > 5) {
						s.State, s.Message = "WEAK_FIX", "Position available, but satellite geometry is weak. Keep the antenna in an open-sky location."
					} else {
						s.State, s.Message = "FIX", "GPS fix is valid. Dongle is receiving satellite data."
					}
					return
				}
			}
			s.HasFix = false
			s.State, s.Message = "SEARCHING", "Dongle is alive and sending NMEA, but it has no position fix yet. This is normal while acquiring satellites."
		case strings.HasSuffix(fields[0], "RMC") && len(fields) >= 8:
			if fields[2] == "A" {
				lat, latErr := parseNMEACoordinate(fields[3], fields[4], true)
				lon, lonErr := parseNMEACoordinate(fields[5], fields[6], false)
				if latErr == nil && lonErr == nil {
					s.Latitude, s.Longitude = lat, lon
					s.HasFix, s.LastFixAt = true, now
					if knots, err := strconv.ParseFloat(fields[7], 64); err == nil {
						s.SpeedKmh = knots * 1.852
					}
					if s.Satellites < 4 || (s.HDOP > 0 && s.HDOP > 5) {
						s.State, s.Message = "WEAK_FIX", "Position available; satellite quality is not yet strong."
					} else {
						s.State, s.Message = "FIX", "GPS fix is valid. Dongle is receiving satellite data."
					}
					return
				}
			}
			s.HasFix = false
			s.State, s.Message = "SEARCHING", "Dongle is sending NMEA, but the receiver reports no active fix yet."
		default:
			if s.State != "FIX" && s.State != "WEAK_FIX" {
				s.State, s.Message = "SEARCHING", "NMEA stream is active; waiting for GGA/RMC position data."
			}
		}
	})
}

func validNMEAChecksum(line string) bool {
	star := strings.LastIndexByte(line, '*')
	if star < 0 {
		return true
	}
	if star+3 != len(line) {
		return false
	}
	want, err := strconv.ParseUint(line[star+1:], 16, 8)
	if err != nil {
		return false
	}
	var got byte
	for i := 1; i < star; i++ {
		got ^= line[i]
	}
	return byte(want) == got
}

func parseNMEACoordinate(raw, hemisphere string, latitude bool) (float64, error) {
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0, fmt.Errorf("invalid NMEA coordinate %q", raw)
	}
	degrees := math.Floor(value / 100)
	minutes := value - degrees*100
	if minutes < 0 || minutes >= 60 {
		return 0, fmt.Errorf("invalid NMEA minutes in %q", raw)
	}
	coordinate := degrees + minutes/60
	limit := 180.0
	if latitude {
		limit = 90
	}
	if coordinate > limit {
		return 0, fmt.Errorf("NMEA coordinate out of range: %q", raw)
	}
	switch strings.ToUpper(hemisphere) {
	case "N", "E":
	case "S", "W":
		coordinate = -coordinate
	default:
		return 0, fmt.Errorf("invalid NMEA hemisphere %q", hemisphere)
	}
	return coordinate, nil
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
