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
	Interface string       `json:"interface,omitempty"`
	Channels  []int        `json:"channels,omitempty"`
	DwellMS   int          `json:"dwell_ms,omitempty"`
	Filter    FilterConfig `json:"filter"`
	Theme     string       `json:"theme,omitempty"`
}

type settingsStore struct {
	mu     sync.Mutex
	path   string
	data   AppSettings
	loaded bool
}

func loadSettings(path string) (*settingsStore, error) {
	s := &settingsStore{path: path}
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

func settingsFromFlags(cfg AppSettings, channels []int, dwellMS int, filter FilterConfig, iface string) AppSettings {
	cfg.Interface = iface
	cfg.Channels = append([]int(nil), channels...)
	cfg.DwellMS = dwellMS
	cfg.Filter = filter
	return cfg
}
