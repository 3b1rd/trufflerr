package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	pluginManifestName = "manifest.json"
	pluginEnvName      = ".env"
	pluginMaxManifest  = 64 * 1024
	pluginMaxInput     = 128 * 1024
	pluginMaxOutput    = 1024 * 1024
	pluginMaxStderr    = 64 * 1024
	pluginDefaultTTL   = 25 * time.Second
	pluginMaxTTL       = 120 * time.Second
)

var pluginIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
var pluginEnvPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// A plugin is an executable in its own directory, described by manifest.json.
// The executable receives one JSON request on stdin and returns one JSON
// response on stdout. No shell is involved in launching a plugin.
type pluginManifest struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	Description string         `json:"description,omitempty"`
	Command     string         `json:"command"`
	Args        []string       `json:"args,omitempty"`
	Environment []string       `json:"environment,omitempty"`
	Actions     []pluginAction `json:"actions"`
}

type pluginAction struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Input          string `json:"input,omitempty"` // none, access_points, or json
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type pluginEntry struct {
	manifest pluginManifest
	dir      string
	runMu    sync.Mutex
}

type pluginManager struct {
	root    string
	mu      sync.RWMutex
	entries map[string]*pluginEntry
	states  map[string]pluginRunState
}

type pluginRunState struct {
	Running  bool           `json:"running"`
	RanAt    time.Time      `json:"ranAt,omitempty"`
	Response PluginResponse `json:"response,omitempty"`
	Error    string         `json:"error,omitempty"`
}

type PluginInfo struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Version     string             `json:"version"`
	Description string             `json:"description,omitempty"`
	Actions     []PluginActionInfo `json:"actions"`
}

type PluginActionInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Input   string `json:"input"`
	Running bool   `json:"running"`
	Status  string `json:"status"`
}

type PluginActionResult struct {
	Title     string   `json:"title"`
	Detail    string   `json:"detail,omitempty"`
	Latitude  *float64 `json:"latitude,omitempty"`
	Longitude *float64 `json:"longitude,omitempty"`
}

type PluginResponse struct {
	OK      bool                 `json:"ok"`
	Message string               `json:"message,omitempty"`
	Items   []PluginActionResult `json:"items,omitempty"`
}

type pluginWireRequest struct {
	Action string          `json:"action"`
	Input  json.RawMessage `json:"input"`
}

type pluginCompletion struct {
	PluginID string
	ActionID string
	Response PluginResponse
	Err      error
}

func newPluginManager(root string) *pluginManager {
	manager := &pluginManager{
		root:    root,
		entries: make(map[string]*pluginEntry),
		states:  make(map[string]pluginRunState),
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

func (m *pluginManager) Reload() error {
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
		manifest, err := readPluginManifest(filepath.Join(dir, pluginManifestName))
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

func readPluginManifest(path string) (pluginManifest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return pluginManifest{}, err
	}
	if !info.Mode().IsRegular() {
		return pluginManifest{}, errors.New("manifest must be a regular file, not a symlink")
	}
	file, err := os.Open(path)
	if err != nil {
		return pluginManifest{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, pluginMaxManifest+1))
	if err != nil {
		return pluginManifest{}, err
	}
	if len(data) > pluginMaxManifest {
		return pluginManifest{}, fmt.Errorf("manifest exceeds %d bytes", pluginMaxManifest)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest pluginManifest
	if err := decoder.Decode(&manifest); err != nil {
		return pluginManifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return pluginManifest{}, errors.New("manifest contains trailing data")
	}
	if err := validatePluginManifest(manifest); err != nil {
		return pluginManifest{}, err
	}
	return manifest, nil
}

func validatePluginManifest(manifest pluginManifest) error {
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
		if action.TimeoutSeconds < 0 || action.TimeoutSeconds > int(pluginMaxTTL.Seconds()) {
			return fmt.Errorf("action %q timeout must be between 0 and %d seconds", action.ID, int(pluginMaxTTL.Seconds()))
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

func (e *pluginEntry) hasAction(id string) bool {
	for _, action := range e.manifest.Actions {
		if action.ID == id {
			return true
		}
	}
	return false
}

func (m *pluginManager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

func (m *pluginManager) List() []PluginInfo {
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
	out := make([]PluginInfo, 0, len(ids))
	for _, id := range ids {
		entry := m.entries[id]
		info := PluginInfo{
			ID: entry.manifest.ID, Name: entry.manifest.Name,
			Version: entry.manifest.Version, Description: entry.manifest.Description,
			Actions: make([]PluginActionInfo, 0, len(entry.manifest.Actions)),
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
			info.Actions = append(info.Actions, PluginActionInfo{
				ID: action.ID, Name: action.Name, Input: action.Input,
				Running: state.Running, Status: status,
			})
		}
		out = append(out, info)
	}
	return out
}

func pluginStateKey(pluginID, actionID string) string { return pluginID + "/" + actionID }

func (m *pluginManager) ActionInput(pluginID, actionID string) (string, bool) {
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

func (m *pluginManager) Status(pluginID, actionID string) pluginRunState {
	if m == nil {
		return pluginRunState{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	state := m.states[pluginStateKey(pluginID, actionID)]
	state.Response.Items = append([]PluginActionResult(nil), state.Response.Items...)
	return state
}

func (m *pluginManager) Run(ctx context.Context, pluginID, actionID string, input json.RawMessage) (PluginResponse, error) {
	if m == nil {
		return PluginResponse{}, errors.New("plugin system is unavailable")
	}
	m.mu.RLock()
	entry := m.entries[pluginID]
	m.mu.RUnlock()
	if entry == nil {
		return PluginResponse{}, fmt.Errorf("plugin %q was not found", pluginID)
	}
	var action *pluginAction
	for i := range entry.manifest.Actions {
		if entry.manifest.Actions[i].ID == actionID {
			action = &entry.manifest.Actions[i]
			break
		}
	}
	if action == nil {
		return PluginResponse{}, fmt.Errorf("action %q was not found in plugin %q", actionID, pluginID)
	}
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	if len(input) > pluginMaxInput || !json.Valid(input) {
		return PluginResponse{}, errors.New("plugin input must be valid JSON and no larger than 128 KiB")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(input, &object); err != nil || object == nil {
		return PluginResponse{}, errors.New("plugin input must be a JSON object")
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

func runPluginCommand(parent context.Context, entry *pluginEntry, action pluginAction, input json.RawMessage) (PluginResponse, error) {
	timeout := pluginDefaultTTL
	if action.TimeoutSeconds > 0 {
		timeout = time.Duration(action.TimeoutSeconds) * time.Second
	}
	if timeout > pluginMaxTTL {
		timeout = pluginMaxTTL
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	command, err := resolvePluginCommand(entry.dir, entry.manifest.Command)
	if err != nil {
		return PluginResponse{}, err
	}
	request, err := json.Marshal(pluginWireRequest{Action: action.ID, Input: input})
	if err != nil {
		return PluginResponse{}, fmt.Errorf("encode plugin request: %w", err)
	}
	cmd := exec.CommandContext(ctx, command, entry.manifest.Args...)
	cmd.Dir = entry.dir
	cmd.Env, err = pluginEnvironment(entry.dir, entry.manifest.Environment)
	if err != nil {
		return PluginResponse{}, err
	}
	cmd.Stdin = bytes.NewReader(request)
	stdout := &boundedBuffer{limit: pluginMaxOutput}
	stderr := &boundedBuffer{limit: pluginMaxStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// The application needs elevated rights for packet capture, but plugins
	// do not. When Trufflerr is root-run, drop the child to nobody before
	// executing third-party code. On an unprivileged desktop run, a plugin
	// can never gain more rights than its parent process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}
	}
	// CommandContext normally kills only the direct child. Plugins may spawn
	// helpers, so terminate the whole process group when the action is cancelled.
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return PluginResponse{}, fmt.Errorf("plugin timed out after %s", timeout)
		}
		if ctx.Err() != nil {
			return PluginResponse{}, fmt.Errorf("plugin cancelled: %w", ctx.Err())
		}
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return PluginResponse{}, fmt.Errorf("plugin command failed: %s", clipText(message, 240))
		}
		return PluginResponse{}, fmt.Errorf("plugin command failed: %w", err)
	}
	if stdout.overflow {
		return PluginResponse{}, fmt.Errorf("plugin output exceeds %d bytes", pluginMaxOutput)
	}
	var response PluginResponse
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return PluginResponse{}, fmt.Errorf("invalid plugin response: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return PluginResponse{}, errors.New("plugin response contains trailing data")
	}
	if len(response.Message) > 2000 || len(response.Items) > 100 {
		return PluginResponse{}, errors.New("plugin response exceeds the supported result size")
	}
	for _, item := range response.Items {
		if strings.TrimSpace(item.Title) == "" || len(item.Title) > 160 || len(item.Detail) > 1000 {
			return PluginResponse{}, errors.New("plugin result item has an invalid title or detail")
		}
		if (item.Latitude == nil) != (item.Longitude == nil) {
			return PluginResponse{}, errors.New("plugin result coordinates must include both latitude and longitude")
		}
		if item.Latitude != nil && (*item.Latitude < -90 || *item.Latitude > 90 || *item.Longitude < -180 || *item.Longitude > 180) {
			return PluginResponse{}, errors.New("plugin result coordinates are out of range")
		}
	}
	if !response.OK {
		message := strings.TrimSpace(response.Message)
		if message == "" {
			message = "plugin reported an error"
		}
		return response, errors.New(message)
	}
	return response, nil
}

type boundedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	original := len(data)
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return original, nil
	}
	if len(data) > remaining {
		b.overflow = true
		data = data[:remaining]
	}
	_, _ = b.Buffer.Write(data)
	return original, nil
}

func resolvePluginCommand(pluginDir, command string) (string, error) {
	if !strings.ContainsRune(command, filepath.Separator) {
		resolved, err := exec.LookPath(command)
		if err != nil {
			return "", fmt.Errorf("plugin command %q was not found in PATH", command)
		}
		return resolved, nil
	}
	candidate := command
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(pluginDir, candidate)
	}
	candidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	root, err := filepath.Abs(pluginDir)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(root, candidate)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("plugin command must be inside its plugin directory or available in PATH")
	}
	info, err := os.Stat(candidate)
	if err != nil {
		return "", fmt.Errorf("plugin command %q: %w", command, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("plugin command %q is not an executable file", command)
	}
	return candidate, nil
}

func pluginEnvironment(pluginDir string, allowed []string) ([]string, error) {
	values := make(map[string]string)
	for _, item := range os.Environ() {
		name, value, ok := strings.Cut(item, "=")
		if ok {
			values[name] = value
		}
	}
	// Keep the runtime search path and home directory controlled by the host;
	// plugin manifests cannot replace them with paths from an untrusted .env.
	values["PATH"] = "/usr/local/bin:/usr/bin:/bin"
	values["HOME"] = "/tmp"
	path := filepath.Join(pluginDir, pluginEnvName)
	if info, statErr := os.Lstat(path); statErr == nil && !info.Mode().IsRegular() {
		return nil, errors.New("plugin .env must be a regular file, not a symlink")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect plugin environment: %w", statErr)
	}
	file, err := os.Open(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read plugin environment: %w", err)
	}
	if err == nil {
		defer file.Close()
		info, statErr := file.Stat()
		if statErr != nil {
			return nil, statErr
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("plugin .env permissions are too open; use chmod 600")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 32*1024+1))
		if readErr != nil {
			return nil, readErr
		}
		if len(data) > 32*1024 {
			return nil, errors.New("plugin .env exceeds 32 KiB")
		}
		for lineNumber, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, value, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("plugin .env line %d is missing '='", lineNumber+1)
			}
			name = strings.TrimSpace(name)
			value = strings.TrimSpace(value)
			if strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"") && len(value) >= 2 {
				value = value[1 : len(value)-1]
			} else if strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") && len(value) >= 2 {
				value = value[1 : len(value)-1]
			}
			if !pluginEnvPattern.MatchString(name) || strings.ContainsRune(value, '\x00') {
				return nil, fmt.Errorf("plugin .env line %d is invalid", lineNumber+1)
			}
			switch name {
			case "PATH", "HOME", "LANG", "LC_ALL":
				return nil, fmt.Errorf("plugin .env line %d uses reserved variable %q", lineNumber+1, name)
			}
			values[name] = value
		}
	}

	permitted := make(map[string]struct{}, len(allowed)+3)
	permitted["PATH"] = struct{}{}
	permitted["LANG"] = struct{}{}
	permitted["LC_ALL"] = struct{}{}
	for _, name := range allowed {
		permitted[name] = struct{}{}
	}
	permitted["HOME"] = struct{}{}
	keys := make([]string, 0, len(permitted))
	for name := range permitted {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, name := range keys {
		if value, ok := values[name]; ok {
			out = append(out, name+"="+value)
		}
	}
	return out, nil
}

func pluginInput(mode string, supplied json.RawMessage) (json.RawMessage, error) {
	switch mode {
	case "", "none":
		return json.RawMessage(`{}`), nil
	case "access_points":
		return json.Marshal(map[string]any{"access_points": liveAPs.Snapshot(APSortSignal)})
	case "json":
		if len(supplied) == 0 {
			return json.RawMessage(`{}`), nil
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(supplied, &object); err != nil || object == nil {
			return nil, errors.New("plugin input must be a JSON object")
		}
		return supplied, nil
	default:
		return nil, fmt.Errorf("unsupported plugin input mode %q", mode)
	}
}
