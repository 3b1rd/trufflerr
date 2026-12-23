package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginEnvironmentAllowlistAndPrivateFilePermissions(t *testing.T) {
	root := t.TempDir()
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
