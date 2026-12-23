package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trufflerr/internal/plugin"
)

func pluginTestDir(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "trufflerr-plugin-test-")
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
	manifest := plugin.Manifest{
		ID: "sample", Name: "Sample plugin", Version: "1.0.0", Command: command,
		Actions: []plugin.Action{{ID: "run", Name: "Run", Input: "json", TimeoutSeconds: timeoutSeconds}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal fixture manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, plugin.ManifestName), data, 0o644); err != nil {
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
	manager := plugin.New(root)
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
	if err := os.WriteFile(filepath.Join(invalidDir, plugin.ManifestName), []byte(`{"id":"other","name":"Bad","command":"true","actions":[{"id":"run","name":"Run"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	manager := plugin.New(root)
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
	reserved := plugin.Manifest{ID: "reserved", Name: "Reserved", Version: "1", Command: "true", Environment: []string{"PATH"}, Actions: []plugin.Action{{ID: "run", Name: "Run"}}}
	if err := plugin.Validate(reserved); err == nil {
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
	manager := plugin.New(root)
	started := time.Now()
	_, err := manager.Run(context.Background(), "sample", "run", json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("plugin error = %v, want timeout", err)
	}
	if time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("plugin timeout took too long: %s", time.Since(started))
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
