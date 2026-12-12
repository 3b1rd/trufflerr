package app

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenBacklightPWMUsesKernelPWMChannel(t *testing.T) {
	root := t.TempDir()
	chipDir := filepath.Join(root, "pwmchip3")
	deviceDir := filepath.Join(chipDir, "device", "of_node")
	channelDir := filepath.Join(chipDir, "pwm0")
	for _, dir := range []string{deviceDir, channelDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(deviceDir, "compatible"), []byte("pwm-gpio\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	gpioCells := make([]byte, 12)
	binary.BigEndian.PutUint32(gpioCells[0:4], 1)
	binary.BigEndian.PutUint32(gpioCells[4:8], gpioLCDBL)
	binary.BigEndian.PutUint32(gpioCells[8:12], 0)
	if err := os.WriteFile(filepath.Join(deviceDir, "gpios"), gpioCells, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"enable", "period", "duty_cycle"} {
		if err := os.WriteFile(filepath.Join(channelDir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pwm, err := openBacklightPWMAt(root)
	if err != nil {
		t.Fatal(err)
	}

	assertPWMValue(t, channelDir, "period", "1000000")
	assertPWMValue(t, channelDir, "duty_cycle", "1000000")
	assertPWMValue(t, channelDir, "enable", "1")

	if err := pwm.setPercent(30); err != nil {
		t.Fatal(err)
	}
	assertPWMValue(t, channelDir, "duty_cycle", "300000")

	if err := pwm.Close(); err != nil {
		t.Fatal(err)
	}
	assertPWMValue(t, channelDir, "duty_cycle", "0")
	assertPWMValue(t, channelDir, "enable", "0")
}

func TestOpenBacklightPWMRequiresGPIO24Provider(t *testing.T) {
	root := t.TempDir()
	chipDir := filepath.Join(root, "pwmchip0")
	deviceDir := filepath.Join(chipDir, "device", "of_node")
	if err := os.MkdirAll(deviceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deviceDir, "compatible"), []byte("pwm-gpio\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	gpioCells := make([]byte, 12)
	binary.BigEndian.PutUint32(gpioCells[4:8], 4)
	if err := os.WriteFile(filepath.Join(deviceDir, "gpios"), gpioCells, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := openBacklightPWMAt(root); err == nil {
		t.Fatal("expected missing GPIO24 PWM provider error")
	}
}

func assertPWMValue(t *testing.T, dir, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s = %q, want %q", name, got, want)
	}
}
