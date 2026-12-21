package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pluginTestDir(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "trufflerr-plugin-test-")
	if err != nil {
		t.Fatalf("create plugin test directory: %v", err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("chmod plugin test directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func writePluginFixture(t *testing.T, root, command string, timeoutSeconds int) {
	t.Helper()
	pluginDir := filepath.Join(root, "sample")
	if err := os.Mkdir(pluginDir, 0o755); err != nil {
		t.Fatalf("create plugin directory: %v", err)
	}
	manifest := pluginManifest{
		ID: "sample", Name: "Sample plugin", Version: "1.0.0", Command: command,
		Actions: []pluginAction{{ID: "run", Name: "Run", Input: "json", TimeoutSeconds: timeoutSeconds}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal fixture manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, pluginManifestName), data, 0o644); err != nil {
		t.Fatalf("write fixture manifest: %v", err)
	}
}

func TestPluginManagerLoadsAndRunsJSONProtocol(t *testing.T) {
	root := pluginTestDir(t)
	writePluginFixture(t, root, "./run.sh", 0)
	pluginDir := filepath.Join(root, "sample")
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":true,\"message\":\"done\",\"items\":[{\"title\":\"Output\",\"detail\":\"works\"}]}'\n"
	if err := os.WriteFile(filepath.Join(pluginDir, "run.sh"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fixture command: %v", err)
	}
	manager := newPluginManager(root)
	if got := manager.Count(); got != 1 {
		t.Fatalf("plugin count = %d, want 1", got)
	}
	if mode, ok := manager.ActionInput("sample", "run"); !ok || mode != "json" {
		t.Fatalf("action input = %q, %t; want json, true", mode, ok)
	}
	response, err := manager.Run(context.Background(), "sample", "run", json.RawMessage(`{"value":42}`))
	if err != nil {
		t.Fatalf("run plugin: %v", err)
	}
	if !response.OK || response.Message != "done" || len(response.Items) != 1 || response.Items[0].Detail != "works" {
		t.Fatalf("unexpected plugin response: %#v", response)
	}
	state := manager.Status("sample", "run")
	if state.Running || state.Error != "" || state.RanAt.IsZero() {
		t.Fatalf("unexpected plugin state after run: %#v", state)
	}
}

func TestPluginManagerRejectsInvalidPluginAndInput(t *testing.T) {
	root := pluginTestDir(t)
	invalidDir := filepath.Join(root, "invalid")
	if err := os.Mkdir(invalidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(invalidDir, pluginManifestName), []byte(`{"id":"other","name":"Bad","command":"true","actions":[{"id":"run","name":"Run"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	manager := newPluginManager(root)
	if manager.Count() != 0 {
		t.Fatalf("invalid plugin was loaded: %#v", manager.List())
	}
	if _, err := manager.Run(context.Background(), "invalid", "run", json.RawMessage(`[]`)); err == nil {
		t.Fatal("running a missing plugin should fail")
	}
	if _, err := pluginInput("json", json.RawMessage(`[]`)); err == nil {
		t.Fatal("array input should be rejected; plugins expect an object")
	}
	if _, err := pluginInput("unknown", nil); err == nil {
		t.Fatal("unknown input mode should be rejected")
	}
	reserved := pluginManifest{ID: "reserved", Name: "Reserved", Version: "1", Command: "true", Environment: []string{"PATH"}, Actions: []pluginAction{{ID: "run", Name: "Run"}}}
	if err := validatePluginManifest(reserved); err == nil {
		t.Fatal("PATH must not be configurable by a plugin manifest")
	}
}

func TestPluginManagerEnforcesActionTimeout(t *testing.T) {
	root := pluginTestDir(t)
	writePluginFixture(t, root, "./run.sh", 1)
	script := "#!/bin/sh\nexec sleep 3\nprintf '%s\\n' '{\"ok\":true}'\n"
	if err := os.WriteFile(filepath.Join(root, "sample", "run.sh"), []byte(script), 0o755); err != nil {
		t.Fatalf("write timeout fixture: %v", err)
	}
	manager := newPluginManager(root)
	started := time.Now()
	_, err := manager.Run(context.Background(), "sample", "run", json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("plugin error = %v, want timeout", err)
	}
	if time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("plugin timeout took too long: %s", time.Since(started))
	}
}

func TestPluginEnvironmentAllowlistAndPrivateFilePermissions(t *testing.T) {
	root := pluginTestDir(t)
	t.Setenv("WIGLE_API_TOKEN", "from-process")
	pluginDir := filepath.Join(root, "sample")
	if err := os.Mkdir(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(pluginDir, pluginEnvName)
	if err := os.WriteFile(path, []byte("WIGLE_API_NAME=from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := pluginEnvironment(pluginDir, []string{"WIGLE_API_NAME", "WIGLE_API_TOKEN"})
	if err != nil {
		t.Fatalf("read plugin environment: %v", err)
	}
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "WIGLE_API_NAME=from-file") || !strings.Contains(joined, "WIGLE_API_TOKEN=from-process") {
		t.Fatalf("allowed plugin variables missing from environment: %q", joined)
	}
	if !strings.Contains(joined, "HOME=/tmp") || !strings.Contains(joined, "PATH=/usr/local/bin:/usr/bin:/bin") {
		t.Fatalf("runtime environment was not restricted: %q", joined)
	}
	if err := os.WriteFile(path, []byte("PATH=/tmp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginEnvironment(pluginDir, []string{"WIGLE_API_NAME"}); err == nil || !strings.Contains(err.Error(), "reserved variable") {
		t.Fatalf("reserved .env variable error = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginEnvironment(pluginDir, []string{"WIGLE_API_NAME"}); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("insecure .env permissions error = %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", path); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginEnvironment(pluginDir, []string{"WIGLE_API_NAME"}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlinked .env error = %v", err)
	}
}

func TestPluginInputAccessPointsIsAnObject(t *testing.T) {
	input, err := pluginInput("access_points", nil)
	if err != nil {
		t.Fatalf("build access-point input: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(input, &payload); err != nil {
		t.Fatalf("decode access-point input: %v", err)
	}
	if _, ok := payload["access_points"]; !ok {
		t.Fatalf("access-point input missing access_points: %s", input)
	}
}
