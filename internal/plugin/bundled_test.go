package plugin

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBundledDevicePlugins(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	root, err := filepath.Abs("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(root); err != nil {
		t.Fatal(err)
	}
	manager := New(root)
	for _, id := range []string{"memory", "thermal", "uptime"} {
		t.Run(id, func(t *testing.T) {
			if mode, ok := manager.ActionInput(id, "read"); !ok || mode != "none" {
				t.Fatalf("missing read action: %s", id)
			}
			result, err := manager.Run(context.Background(), id, "read", nil)
			if err != nil || !result.OK || result.Message == "" {
				t.Fatalf("%+v, %v", result, err)
			}
			if len(result.Items) == 0 && !(id == "thermal" && result.Message == "No sensor") {
				t.Fatal("missing readings")
			}
		})
	}
}
