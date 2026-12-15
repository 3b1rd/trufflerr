package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// AppSettings stores the small set of preferences needed for unattended
// boots. Command-line flags take precedence over values in this file.
type AppSettings struct {
	Interface                 string       `json:"interface,omitempty"`
	InterfaceType             string       `json:"interface_type,omitempty"`
	Channels                  []int        `json:"channels,omitempty"`
	DwellMS                   int          `json:"dwell_ms,omitempty"`
	Filter                    FilterConfig `json:"filter"`
	Brightness                int          `json:"brightness,omitempty"`
	Theme                     string       `json:"theme,omitempty"`
	Monochrome                bool         `json:"monochrome,omitempty"`
	InvertColors              bool         `json:"invert_colors,omitempty"`
	Rotation                  int          `json:"rotation,omitempty"`
	SplashEnabled             bool         `json:"splash_enabled"`
	LiveMonitorDisabled       bool         `json:"live_monitor_disabled,omitempty"`
	GPSGeotaggingEnabled      bool         `json:"gps_geotagging_enabled"`
	GPSEnabled                bool         `json:"gps_enabled"`
	SkipInterfaceSelectorOnce bool         `json:"skip_interface_selector_once,omitempty"`
}

type settingsStore struct {
	mu     sync.Mutex
	path   string
	data   AppSettings
	loaded bool
}

func loadSettings(path string) (*settingsStore, error) {
	s := &settingsStore{path: path, data: AppSettings{SplashEnabled: true, Brightness: lcdBrightnessMax, GPSGeotaggingEnabled: true, GPSEnabled: true}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read settings %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &s.data); err != nil {
		return nil, fmt.Errorf("parse settings %s: %w", path, err)
	}
	if s.data.Brightness == 0 {
		s.data.Brightness = lcdBrightnessMax
	} else {
		s.data.Brightness = normalizeBrightness(s.data.Brightness)
	}
	s.loaded = true
	return s, nil
}

func (s *settingsStore) snapshot() AppSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.data
	out.Channels = append([]int(nil), s.data.Channels...)
	return out
}

func (s *settingsStore) consumeInterfaceSelectorSkip() (bool, error) {
	current := s.snapshot()
	if !current.SkipInterfaceSelectorOnce {
		return false, nil
	}
	current.SkipInterfaceSelectorOnce = false
	if err := s.save(current); err != nil {
		return false, err
	}
	return true, nil
}

func (s *settingsStore) save(data AppSettings) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data.Channels = append([]int(nil), data.Channels...)
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("write settings temp file: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace settings file: %w", err)
	}
	s.data = data
	s.loaded = true
	return nil
}

func settingsFromFlags(cfg AppSettings, channels []int, dwellMS int, filter FilterConfig, iface, interfaceType string) AppSettings {
	cfg.Interface = iface
	cfg.InterfaceType = normalizeInterfaceKind(interfaceType)
	cfg.Channels = append([]int(nil), channels...)
	cfg.DwellMS = dwellMS
	cfg.Filter = filter
	cfg.Rotation = normalizeRotation(cfg.Rotation)
	return cfg
}

func normalizeRotation(degrees int) int {
	switch degrees {
	case 0, 90, 180, 270:
		return degrees
	default:
		return 0
	}
}

func normalizeBrightness(percent int) int {
	if percent < lcdBrightnessMin {
		return lcdBrightnessMin
	}
	if percent > lcdBrightnessMax {
		return lcdBrightnessMax
	}
	return percent / lcdBrightnessStep * lcdBrightnessStep
}

func normalizeInterfaceKind(kind string) string {
	switch kind {
	case interfaceKindWiFi, interfaceKindEthernet:
		return kind
	default:
		return interfaceKindWiFi
	}
}
