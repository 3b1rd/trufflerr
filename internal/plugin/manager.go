package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type pluginEntry struct {
	manifest Manifest
	dir      string
	runMu    sync.Mutex
}

type Manager struct {
	root    string
	mu      sync.RWMutex
	entries map[string]*pluginEntry
	states  map[string]RunState
}

type RunState struct {
	Running  bool      `json:"running"`
	RanAt    time.Time `json:"ranAt,omitempty"`
	Response Response  `json:"response,omitempty"`
	Error    string    `json:"error,omitempty"`
}

type Info struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Description string       `json:"description,omitempty"`
	Actions     []ActionInfo `json:"actions"`
}

type ActionInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Input   string `json:"input"`
	Running bool   `json:"running"`
	Status  string `json:"status"`
}

type Result struct {
	Title     string   `json:"title"`
	Detail    string   `json:"detail,omitempty"`
	Latitude  *float64 `json:"latitude,omitempty"`
	Longitude *float64 `json:"longitude,omitempty"`
}

type Response struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message,omitempty"`
	Items   []Result `json:"items,omitempty"`
}

func New(root string) *Manager {
	manager := &Manager{
		root:    root,
		entries: make(map[string]*pluginEntry),
		states:  make(map[string]RunState),
	}
	if err := manager.Reload(); err != nil {
		// A missing plugin directory is a normal first-run condition. Other
		// discovery errors are logged without preventing packet capture.
		if !errors.Is(err, os.ErrNotExist) {
			logPluginError("discover plugins", err)
		}
	}
	return manager
}

func logPluginError(operation string, err error) {
	// Keep plugin failures visible in the service journal without including
	// environment values or request contents.
	fmt.Fprintf(os.Stderr, "trufflerr: %s: %v\n", operation, err)
}

func (m *Manager) Reload() error {
	if m == nil {
		return nil
	}
	if strings.TrimSpace(m.root) == "" {
		return errors.New("plugin directory is empty")
	}
	if err := os.MkdirAll(m.root, 0o755); err != nil {
		return fmt.Errorf("create plugin directory: %w", err)
	}
	entries, err := os.ReadDir(m.root)
	if err != nil {
		return err
	}
	loaded := make(map[string]*pluginEntry)
	for _, dirEntry := range entries {
		if !dirEntry.IsDir() || !pluginIDPattern.MatchString(dirEntry.Name()) {
			continue
		}
		dir := filepath.Join(m.root, dirEntry.Name())
		manifest, err := readPluginManifest(filepath.Join(dir, ManifestName))
		if err != nil {
			logPluginError("load plugin "+dirEntry.Name(), err)
			continue
		}
		if manifest.ID != dirEntry.Name() {
			logPluginError("load plugin "+dirEntry.Name(), fmt.Errorf("manifest id %q does not match directory", manifest.ID))
			continue
		}
		loaded[manifest.ID] = &pluginEntry{manifest: manifest, dir: dir}
	}

	m.mu.Lock()
	// Keep the live entry (and its execution lock) while one of its actions
	// is running. Newly installed plugins are still picked up immediately.
	for id, existing := range m.entries {
		busy := false
		for key, state := range m.states {
			if state.Running && strings.HasPrefix(key, id+"/") {
				busy = true
				break
			}
		}
		if busy {
			if _, present := loaded[id]; present {
				loaded[id] = existing
			}
		}
	}
	m.entries = loaded
	for key := range m.states {
		pluginID, actionID, ok := strings.Cut(key, "/")
		if !ok || loaded[pluginID] == nil || !loaded[pluginID].hasAction(actionID) {
			delete(m.states, key)
		}
	}
	m.mu.Unlock()
	return nil
}

func (e *pluginEntry) hasAction(id string) bool {
	for _, action := range e.manifest.Actions {
		if action.ID == id {
			return true
		}
	}
	return false
}

func (m *Manager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

func (m *Manager) List() []Info {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.entries))
	for id := range m.entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Info, 0, len(ids))
	for _, id := range ids {
		entry := m.entries[id]
		info := Info{
			ID: entry.manifest.ID, Name: entry.manifest.Name,
			Version: entry.manifest.Version, Description: entry.manifest.Description,
			Actions: make([]ActionInfo, 0, len(entry.manifest.Actions)),
		}
		for _, action := range entry.manifest.Actions {
			state := m.states[pluginStateKey(id, action.ID)]
			status := "READY"
			if state.Running {
				status = "RUNNING"
			} else if state.Error != "" {
				status = "ERROR"
			} else if !state.RanAt.IsZero() {
				status = "DONE"
			}
			info.Actions = append(info.Actions, ActionInfo{
				ID: action.ID, Name: action.Name, Input: action.Input,
				Running: state.Running, Status: status,
			})
		}
		out = append(out, info)
	}
	return out
}

func pluginStateKey(pluginID, actionID string) string { return pluginID + "/" + actionID }

func (m *Manager) ActionInput(pluginID, actionID string) (string, bool) {
	if m == nil {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry := m.entries[pluginID]
	if entry == nil {
		return "", false
	}
	for _, action := range entry.manifest.Actions {
		if action.ID == actionID {
			return action.Input, true
		}
	}
	return "", false
}

func (m *Manager) Status(pluginID, actionID string) RunState {
	if m == nil {
		return RunState{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	state := m.states[pluginStateKey(pluginID, actionID)]
	state.Response.Items = append([]Result(nil), state.Response.Items...)
	return state
}

func (m *Manager) Run(ctx context.Context, pluginID, actionID string, input json.RawMessage) (Response, error) {
	if m == nil {
		return Response{}, errors.New("plugin system is unavailable")
	}
	m.mu.RLock()
	entry := m.entries[pluginID]
	m.mu.RUnlock()
	if entry == nil {
		return Response{}, fmt.Errorf("plugin %q was not found", pluginID)
	}
	var action *Action
	for i := range entry.manifest.Actions {
		if entry.manifest.Actions[i].ID == actionID {
			action = &entry.manifest.Actions[i]
			break
		}
	}
	if action == nil {
		return Response{}, fmt.Errorf("action %q was not found in plugin %q", actionID, pluginID)
	}
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	if len(input) > pluginMaxInput || !json.Valid(input) {
		return Response{}, errors.New("plugin input must be valid JSON and no larger than 128 KiB")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(input, &object); err != nil || object == nil {
		return Response{}, errors.New("plugin input must be a JSON object")
	}

	entry.runMu.Lock()
	defer entry.runMu.Unlock()
	key := pluginStateKey(pluginID, actionID)
	m.mu.Lock()
	state := m.states[key]
	state.Running = true
	state.Error = ""
	m.states[key] = state
	m.mu.Unlock()

	response, runErr := runPluginCommand(ctx, entry, *action, input)
	m.mu.Lock()
	state = m.states[key]
	state.Running = false
	state.RanAt = time.Now()
	state.Response = response
	if runErr != nil {
		state.Error = runErr.Error()
	}
	m.states[key] = state
	m.mu.Unlock()
	return response, runErr
}
