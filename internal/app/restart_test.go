package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestartFallsBackToCurrentProcessWhenServiceIsInactive(t *testing.T) {
	settings := &settingsStore{path: filepath.Join(t.TempDir(), "trufflerr.json")}
	if err := settings.save(AppSettings{Interface: "eth0", SplashEnabled: true}); err != nil {
		t.Fatal(err)
	}

	serviceCalls := 0
	processCalls := 0
	err := requestApplicationRestartWith(
		settings,
		true,
		func() bool { return false },
		func() error {
			serviceCalls++
			return nil
		},
		func() error {
			processCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("restart request: %v", err)
	}
	if serviceCalls != 0 || processCalls != 1 {
		t.Fatalf("restart backends called service=%d process=%d; want service=0 process=1", serviceCalls, processCalls)
	}
	if !settings.snapshot().SkipInterfaceSelectorOnce {
		t.Fatal("interface restart must preserve the one-time selector skip for the replacement process")
	}
}

func TestRestartUsesActiveSystemdService(t *testing.T) {
	settings := &settingsStore{path: filepath.Join(t.TempDir(), "trufflerr.json")}
	serviceCalls := 0
	processCalls := 0
	err := requestApplicationRestartWith(
		settings,
		false,
		func() bool { return true },
		func() error {
			serviceCalls++
			return nil
		},
		func() error {
			processCalls++
			return nil
		},
	)
	if err != nil {
		t.Fatalf("restart request: %v", err)
	}
	if serviceCalls != 1 || processCalls != 0 {
		t.Fatalf("restart backends called service=%d process=%d; want service=1 process=0", serviceCalls, processCalls)
	}
}

func TestRestartFailureClearsOneTimeSelectorSkip(t *testing.T) {
	settings := &settingsStore{path: filepath.Join(t.TempDir(), "trufflerr.json")}
	if err := settings.save(AppSettings{Interface: "eth0", SplashEnabled: true}); err != nil {
		t.Fatal(err)
	}

	wantErr := os.ErrPermission
	err := requestApplicationRestartWith(
		settings,
		true,
		func() bool { return false },
		nil,
		func() error { return wantErr },
	)
	if err != wantErr {
		t.Fatalf("restart error = %v, want %v", err, wantErr)
	}
	if settings.snapshot().SkipInterfaceSelectorOnce {
		t.Fatal("failed restart must clear the one-time selector skip")
	}
}

func TestWaitForRestartParentClearsEnvironmentMarker(t *testing.T) {
	const nonexistentPID = "2147483647"
	if err := os.Setenv(restartParentEnv, nonexistentPID); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv(restartParentEnv)

	if err := waitForRestartParent(); err != nil {
		t.Fatalf("wait for already-exited parent: %v", err)
	}
	if got := os.Getenv(restartParentEnv); got != "" {
		t.Fatalf("restart marker was not cleared: %q", got)
	}
}

func TestArgsWithoutInterfaceOverride(t *testing.T) {
	got := argsWithoutInterfaceOverride([]string{
		"-lcd=1", "-iface", "wlan0", "-mode=auto", "--iface=eth0", "-channels=1,6,11",
	})
	want := []string{"-lcd=1", "-mode=auto", "-channels=1,6,11"}
	if len(got) != len(want) {
		t.Fatalf("filtered args = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("filtered args = %#v, want %#v", got, want)
		}
	}
}
