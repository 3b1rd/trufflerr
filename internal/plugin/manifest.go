package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	ManifestName      = "manifest.json"
	pluginEnvName     = ".env"
	pluginMaxManifest = 64 * 1024
	pluginMaxInput    = 128 * 1024
	pluginMaxOutput   = 1024 * 1024
	pluginMaxStderr   = 64 * 1024
	pluginDefaultTTL  = 25 * time.Second
	MaxTTL            = 120 * time.Second
)

var pluginIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
var pluginEnvPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// A plugin is an executable in its own directory, described by manifest.json.
// The executable receives one JSON request on stdin and returns one JSON
// response on stdout. No shell is involved in launching a plugin.
type Manifest struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Description string   `json:"description,omitempty"`
	Command     string   `json:"command"`
	Args        []string `json:"args,omitempty"`
	Environment []string `json:"environment,omitempty"`
	Actions     []Action `json:"actions"`
}

type Action struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Input          string `json:"input,omitempty"` // none, access_points, or json
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

func readPluginManifest(path string) (Manifest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, err
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, errors.New("manifest must be a regular file, not a symlink")
	}
	file, err := os.Open(path)
	if err != nil {
		return Manifest{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, pluginMaxManifest+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(data) > pluginMaxManifest {
		return Manifest{}, fmt.Errorf("manifest exceeds %d bytes", pluginMaxManifest)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Manifest{}, errors.New("manifest contains trailing data")
	}
	if err := Validate(manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func Validate(manifest Manifest) error {
	if !pluginIDPattern.MatchString(manifest.ID) {
		return fmt.Errorf("invalid plugin id %q", manifest.ID)
	}
	if strings.TrimSpace(manifest.Name) == "" || len([]rune(manifest.Name)) > 48 {
		return errors.New("plugin name must contain 1 to 48 characters")
	}
	if strings.TrimSpace(manifest.Version) == "" || len([]rune(manifest.Version)) > 32 {
		return errors.New("plugin version must contain 1 to 32 characters")
	}
	if len([]rune(manifest.Description)) > 240 {
		return errors.New("plugin description must not exceed 240 characters")
	}
	if strings.TrimSpace(manifest.Command) == "" || len(manifest.Command) > 256 || strings.ContainsRune(manifest.Command, '\x00') {
		return errors.New("plugin command is empty or invalid")
	}
	for _, arg := range manifest.Args {
		if len(arg) > 256 || strings.ContainsRune(arg, '\x00') {
			return errors.New("plugin arguments must not exceed 256 bytes or contain NUL")
		}
	}
	if len(manifest.Actions) == 0 || len(manifest.Actions) > 32 {
		return errors.New("plugin must define between 1 and 32 actions")
	}
	seenActions := make(map[string]struct{}, len(manifest.Actions))
	for i := range manifest.Actions {
		action := &manifest.Actions[i]
		if !pluginIDPattern.MatchString(action.ID) {
			return fmt.Errorf("invalid action id %q", action.ID)
		}
		if strings.TrimSpace(action.Name) == "" || len([]rune(action.Name)) > 48 {
			return fmt.Errorf("action %q must have a name of 1 to 48 characters", action.ID)
		}
		if _, exists := seenActions[action.ID]; exists {
			return fmt.Errorf("duplicate action id %q", action.ID)
		}
		seenActions[action.ID] = struct{}{}
		if action.Input == "" {
			action.Input = "none"
		}
		switch action.Input {
		case "none", "access_points", "json":
		default:
			return fmt.Errorf("action %q has unsupported input mode %q", action.ID, action.Input)
		}
		if action.TimeoutSeconds < 0 || action.TimeoutSeconds > int(MaxTTL.Seconds()) {
			return fmt.Errorf("action %q timeout must be between 0 and %d seconds", action.ID, int(MaxTTL.Seconds()))
		}
	}
	seenEnv := make(map[string]struct{}, len(manifest.Environment))
	for _, name := range manifest.Environment {
		if !pluginEnvPattern.MatchString(name) {
			return fmt.Errorf("invalid environment variable name %q", name)
		}
		switch name {
		case "PATH", "HOME", "LANG", "LC_ALL":
			return fmt.Errorf("environment variable %q is reserved by the plugin runner", name)
		}
		if _, exists := seenEnv[name]; exists {
			return fmt.Errorf("duplicate environment variable %q", name)
		}
		seenEnv[name] = struct{}{}
	}
	if len(manifest.Args) > 32 || len(manifest.Environment) > 32 {
		return errors.New("plugin args or environment list is too long")
	}
	return nil
}
