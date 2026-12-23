package plugin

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
	"sort"
	"strings"
	"syscall"
	"time"
)

type pluginWireRequest struct {
	Action string          `json:"action"`
	Input  json.RawMessage `json:"input"`
}

func runPluginCommand(parent context.Context, entry *pluginEntry, action Action, input json.RawMessage) (Response, error) {
	timeout := pluginDefaultTTL
	if action.TimeoutSeconds > 0 {
		timeout = time.Duration(action.TimeoutSeconds) * time.Second
	}
	if timeout > MaxTTL {
		timeout = MaxTTL
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	command, err := resolvePluginCommand(entry.dir, entry.manifest.Command)
	if err != nil {
		return Response{}, err
	}
	request, err := json.Marshal(pluginWireRequest{Action: action.ID, Input: input})
	if err != nil {
		return Response{}, fmt.Errorf("encode plugin request: %w", err)
	}
	cmd := exec.CommandContext(ctx, command, entry.manifest.Args...)
	cmd.Dir = entry.dir
	cmd.Env, err = pluginEnvironment(entry.dir, entry.manifest.Environment)
	if err != nil {
		return Response{}, err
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
			return Response{}, fmt.Errorf("plugin timed out after %s", timeout)
		}
		if ctx.Err() != nil {
			return Response{}, fmt.Errorf("plugin cancelled: %w", ctx.Err())
		}
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return Response{}, fmt.Errorf("plugin command failed: %.240s", message)
		}
		return Response{}, fmt.Errorf("plugin command failed: %w", err)
	}
	if stdout.overflow {
		return Response{}, fmt.Errorf("plugin output exceeds %d bytes", pluginMaxOutput)
	}
	var response Response
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return Response{}, fmt.Errorf("invalid plugin response: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Response{}, errors.New("plugin response contains trailing data")
	}
	if len(response.Message) > 2000 || len(response.Items) > 100 {
		return Response{}, errors.New("plugin response exceeds the supported result size")
	}
	for _, item := range response.Items {
		if strings.TrimSpace(item.Title) == "" || len(item.Title) > 160 || len(item.Detail) > 1000 {
			return Response{}, errors.New("plugin result item has an invalid title or detail")
		}
		if (item.Latitude == nil) != (item.Longitude == nil) {
			return Response{}, errors.New("plugin result coordinates must include both latitude and longitude")
		}
		if item.Latitude != nil && (*item.Latitude < -90 || *item.Latitude > 90 || *item.Longitude < -180 || *item.Longitude > 180) {
			return Response{}, errors.New("plugin result coordinates are out of range")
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
