package app

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestSerialGLLAndResync(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = w.WriteString("noise$broken$GNGLL,4916.45,N,12311.12,W,225444,A,A\r\n$GPGSV,1,1,00\r\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	g := newGPSMonitor()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = g.readNMEA(ctx, r, true)
	s := g.Snapshot()
	if !s.HasFix || s.NMEASentences != 2 || s.Longitude >= 0 || s.Latitude <= 0 {
		t.Fatalf("bad stream: %+v", s)
	}
	g.processNMEALine("$GNGLL,4916.45,N,12311.12,W,225444,V,N")
	if g.Snapshot().HasFix {
		t.Fatal("void GLL kept position")
	}
}

func TestNoStaleGeotagsWithLiveTelemetry(t *testing.T) {
	g := newGPSMonitor()
	g.processNMEALine("$GNGLL,4916.45,N,12311.12,W,225444,A,A")
	g.setStatus(func(s *GPSStatus) { s.Connected = true; s.LastFixAt = time.Now().Add(-gpsStaleTimeout - time.Second) })
	g.processNMEALine("$GPGSV,1,1,00")
	if s := g.Snapshot(); s.HasFix || s.State != "STALE" {
		t.Fatalf("stale fix retained: %+v", s)
	}
	setCaptureGPSMonitor(g)
	setCaptureGPSGeotagging(true)
	defer setCaptureGPSMonitor(nil)
	if captureGPSObservation() != nil {
		t.Fatal("stale geotag")
	}
}

func TestGPSInvalidData(t *testing.T) {
	g := newGPSMonitor()
	g.processNMEALine("$GNGGA,123519,4807.038,N,01131.000,E,1,08,NaN,+Inf,M")
	if _, err := json.Marshal(g.Snapshot()); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"$GNGLL,4916.45,E,12311.12,W,225444,A,A",
		"$GNGLL,4916.45,N,12311.12,W,225444,A,S",
		"$GNGGA,123519,4807.038,N,01131.000,E,8,08,1.2,0,M",
		"$GNRMC,123519,A,4807.038,N,01131.000,E,0,0,230394,,,N",
	} {
		g.processNMEALine(line)
		if g.Snapshot().HasFix {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestBaudConfiguration(t *testing.T) {
	for setting, want := range map[string]int{"": 9600, "4800": 4800, " 115200 ": 115200, "auto": 9600} {
		rates, err := gpsBaudRates(setting)
		if err != nil || rates[0] != want || (setting == "auto" && len(rates) != 6) {
			t.Fatalf("%s: %v, %v", setting, rates, err)
		}
	}
	if _, err := gpsBaudRates("0"); err == nil {
		t.Fatal("invalid speed accepted")
	}
}
