package app

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	trufflerrServiceUnit = "trufflerr.service"
	restartParentEnv     = "TRUFFLERR_RESTART_PARENT_PID"
)

// requestApplicationRestart prefers systemd when Trufflerr is managed by an
// active unit. When the binary was started manually, it starts a replacement
// process and asks the current process to exit through its normal SIGTERM
// cleanup path. This keeps restart controls useful in both launch modes.
func requestApplicationRestart(settings *settingsStore, skipInterfaceSelector bool) error {
	return requestApplicationRestartWith(
		settings,
		skipInterfaceSelector,
		func() bool {
			return isCurrentSystemdServiceProcess(trufflerrServiceUnit)
		},
		func() error {
			out, err := exec.Command("systemctl", "--no-block", "restart", trufflerrServiceUnit).CombinedOutput()
			if err != nil {
				return fmt.Errorf("request systemd restart: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		func() error { return restartCurrentProcess(skipInterfaceSelector) },
	)
}

func requestApplicationRestartWith(
	settings *settingsStore,
	skipInterfaceSelector bool,
	serviceIsActive func() bool,
	restartService func() error,
	restartProcess func() error,
) error {
	if settings == nil {
		return fmt.Errorf("settings store is unavailable")
	}

	if skipInterfaceSelector {
		next := settings.snapshot()
		next.SkipInterfaceSelectorOnce = true
		if err := settings.save(next); err != nil {
			return fmt.Errorf("save one-time interface selector skip: %w", err)
		}
	}

	var err error
	if serviceIsActive != nil && serviceIsActive() {
		if restartService == nil {
			err = fmt.Errorf("systemd restart is unavailable")
		} else {
			err = restartService()
		}
	} else if restartProcess == nil {
		err = fmt.Errorf("process restart is unavailable")
	} else {
		err = restartProcess()
	}

	if err != nil && skipInterfaceSelector {
		next := settings.snapshot()
		next.SkipInterfaceSelectorOnce = false
		if saveErr := settings.save(next); saveErr != nil {
			err = fmt.Errorf("%w; also failed to clear one-time interface selector skip: %v", err, saveErr)
		}
	}
	return err
}

func isCurrentSystemdServiceProcess(serviceUnit string) bool {
	out, err := exec.Command("systemctl", "show", "--property=MainPID", "--value", serviceUnit).Output()
	if err != nil {
		return false
	}
	mainPID, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return err == nil && mainPID == os.Getpid()
}

func restartCurrentProcess(skipInterfaceSelector bool) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}

	args := os.Args[1:]
	if skipInterfaceSelector {
		args = argsWithoutInterfaceOverride(args)
	}
	cmd := exec.Command(executable, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", restartParentEnv, os.Getpid()))
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start replacement process: %w", err)
	}
	if err := cmd.Process.Release(); err != nil {
		return fmt.Errorf("release replacement process: %w", err)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		return fmt.Errorf("request graceful shutdown for current process: %w", err)
	}
	return nil
}

// waitForRestartParent prevents a manually launched replacement process from
// opening the capture socket or database until the previous process has
// handled SIGTERM, closed its PCAPNG file, and exited.
func waitForRestartParent() error {
	rawPID := strings.TrimSpace(os.Getenv(restartParentEnv))
	if rawPID == "" {
		return nil
	}
	_ = os.Unsetenv(restartParentEnv)

	parentPID, err := strconv.Atoi(rawPID)
	if err != nil || parentPID <= 0 {
		return fmt.Errorf("invalid restart parent PID %q", rawPID)
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		err := syscall.Kill(parentPID, 0)
		if err == syscall.ESRCH {
			return nil
		}
		if err != nil && err != syscall.EPERM {
			return fmt.Errorf("check restart parent process %d: %w", parentPID, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for previous Trufflerr process %d to exit", parentPID)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// argsWithoutInterfaceOverride removes an explicit -iface value so the
// replacement process uses the newly persisted interface selection.
func argsWithoutInterfaceOverride(args []string) []string {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-iface" || arg == "--iface" {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-iface=") || strings.HasPrefix(arg, "--iface=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}
