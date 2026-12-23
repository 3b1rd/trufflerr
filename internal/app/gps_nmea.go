package app

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

func (g *gpsMonitor) processNMEALine(line string) bool {
	if !strings.HasPrefix(line, "$") || !validNMEAChecksum(line) {
		return false
	}
	body, _, _ := strings.Cut(line[1:], "*")
	fields := strings.Split(body, ",")
	if len(fields) < 2 || len(fields[0]) != 5 {
		return false
	}
	for _, ch := range fields[0] {
		if ch < 'A' || ch > 'Z' {
			return false
		}
	}
	now := time.Now()
	g.setStatus(func(s *GPSStatus) {
		s.NMEASentences++
		s.LastMessageAt = now
		s.LastError = ""
		// Each position sentence places its latitude and longitude in four
		// adjacent fields. Validate them through one path for all talker IDs.
		var first int
		valid := false
		switch fields[0][2:] {
		case "GGA":
			if len(fields) < 10 {
				return
			}
			first = 2
			quality, _ := strconv.Atoi(fields[6])
			sats, _ := strconv.Atoi(fields[7])
			s.FixQuality, s.Satellites = quality, max(0, min(sats, 255))
			s.HDOP = max(0, finiteNMEA(fields[8]))
			s.AltitudeMeters = finiteNMEA(fields[9])
			g.lastGGA = now
			valid = quality >= 1 && quality <= 5
		case "GLL":
			if len(fields) < 7 {
				return
			}
			first = 1
			valid = fields[6] == "A" && (len(fields) <= 7 || validPositionMode(fields[7]))
		case "RMC":
			if len(fields) < 8 {
				return
			}
			first = 3
			valid = fields[2] == "A" && (len(fields) <= 12 || validPositionMode(fields[12]))
			g.lastRMC = now
			s.SpeedKmh = 0
			if knots := finiteNMEA(fields[7]); valid && knots > 0 && knots < 10000 {
				s.SpeedKmh = knots * 1.852
			}
		default:
			if !s.HasFix {
				s.State, s.Message = "SEARCHING", "NMEA stream is active. Waiting for GGA, RMC or GLL."
			}
			return
		}
		lat, latErr := parseNMEACoordinate(fields[first], fields[first+1], true)
		lon, lonErr := parseNMEACoordinate(fields[first+2], fields[first+3], false)
		if !valid || latErr != nil || lonErr != nil {
			s.HasFix = false
			s.State, s.Message = "SEARCHING", "Waiting for a valid receiver position."
			return
		}
		s.Latitude, s.Longitude, s.LastFixAt, s.HasFix = lat, lon, now, true
		s.State, s.Message = "FIX", "Valid receiver position."
		if now.Sub(g.lastGGA) > gpsStaleTimeout || s.Satellites < 4 || s.HDOP > 5 {
			s.State, s.Message = "WEAK_FIX", "Position available. Satellite quality is limited or unknown."
		}
	})
	return true
}

func validPositionMode(mode string) bool {
	switch mode {
	case "", "A", "D", "R", "F", "P":
		return true
	}
	return false
}

func finiteNMEA(raw string) float64 {
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func validNMEAChecksum(line string) bool {
	star := strings.LastIndexByte(line, '*')
	if star < 0 {
		return true
	}
	if star+3 != len(line) || strings.IndexByte(line, '*') != star {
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
	hemisphere = strings.ToUpper(hemisphere)
	if latitude && hemisphere != "N" && hemisphere != "S" || !latitude && hemisphere != "E" && hemisphere != "W" {
		return 0, fmt.Errorf("wrong axis for hemisphere %q", hemisphere)
	}
	switch hemisphere {
	case "N", "E":
	case "S", "W":
		coordinate = -coordinate
	default:
		return 0, fmt.Errorf("invalid NMEA hemisphere %q", hemisphere)
	}
	return coordinate, nil
}
