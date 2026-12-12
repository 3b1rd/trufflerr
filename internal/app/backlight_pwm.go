package app

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	backlightPWMPeriodNS int64 = 1_000_000
	backlightPWMRoot           = "/sys/class/pwm"
)

type backlightPWM struct {
	channelDir string
}

func openBacklightPWM() (*backlightPWM, error) {
	return openBacklightPWMAt(backlightPWMRoot)
}

func openBacklightPWMAt(root string) (*backlightPWM, error) {
	chips, err := filepath.Glob(filepath.Join(root, "pwmchip*"))
	if err != nil {
		return nil, fmt.Errorf("list PWM controllers: %w", err)
	}

	for _, chipDir := range chips {
		if !isBacklightPWMChip(chipDir) {
			continue
		}

		channelDir := filepath.Join(chipDir, "pwm0")
		if _, err := os.Stat(channelDir); os.IsNotExist(err) {
			if err := writePWMAttribute(filepath.Join(chipDir, "export"), "0"); err != nil {
				if _, statErr := os.Stat(channelDir); statErr != nil {
					return nil, fmt.Errorf("export LCD backlight PWM: %w", err)
				}
			}
			if err := waitForPWMChannel(channelDir); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, fmt.Errorf("inspect LCD backlight PWM: %w", err)
		}

		pwm := &backlightPWM{channelDir: channelDir}
		if err := pwm.initialize(); err != nil {
			return nil, err
		}
		return pwm, nil
	}

	return nil, fmt.Errorf("LCD backlight PWM on GPIO%d is unavailable; enable dtoverlay=pwm-gpio,gpio=%d", gpioLCDBL, gpioLCDBL)
}

func isBacklightPWMChip(chipDir string) bool {
	deviceDir := filepath.Join(chipDir, "device", "of_node")
	compatible, err := os.ReadFile(filepath.Join(deviceDir, "compatible"))
	if err != nil || !strings.Contains(string(compatible), "pwm-gpio") {
		return false
	}

	gpioCells, err := os.ReadFile(filepath.Join(deviceDir, "gpios"))
	if err != nil || len(gpioCells) < 8 {
		return false
	}
	return binary.BigEndian.Uint32(gpioCells[4:8]) == gpioLCDBL
}

func waitForPWMChannel(channelDir string) error {
	for range 50 {
		if _, err := os.Stat(channelDir); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("LCD backlight PWM channel did not appear at %s", channelDir)
}

func writePWMAttribute(path, value string) error {
	return os.WriteFile(path, []byte(value), 0)
}

func (p *backlightPWM) initialize() error {
	if err := writePWMAttribute(filepath.Join(p.channelDir, "enable"), "0"); err != nil {
		return fmt.Errorf("disable LCD backlight PWM: %w", err)
	}
	if err := writePWMAttribute(filepath.Join(p.channelDir, "period"), fmt.Sprint(backlightPWMPeriodNS)); err != nil {
		return fmt.Errorf("set LCD backlight PWM period: %w", err)
	}
	if err := writePWMAttribute(filepath.Join(p.channelDir, "duty_cycle"), fmt.Sprint(backlightPWMPeriodNS)); err != nil {
		return fmt.Errorf("set LCD backlight PWM duty cycle: %w", err)
	}
	if err := writePWMAttribute(filepath.Join(p.channelDir, "enable"), "1"); err != nil {
		return fmt.Errorf("enable LCD backlight PWM: %w", err)
	}
	return nil
}

func (p *backlightPWM) setPercent(percent int) error {
	if percent < 0 || percent > 100 {
		return fmt.Errorf("LCD backlight PWM percent out of range: %d", percent)
	}
	duty := backlightPWMPeriodNS * int64(percent) / 100
	if err := writePWMAttribute(filepath.Join(p.channelDir, "duty_cycle"), fmt.Sprint(duty)); err != nil {
		return fmt.Errorf("set LCD backlight brightness: %w", err)
	}
	return nil
}

func (p *backlightPWM) Close() error {
	if p == nil {
		return nil
	}
	if err := p.setPercent(0); err != nil {
		return err
	}
	if err := writePWMAttribute(filepath.Join(p.channelDir, "enable"), "0"); err != nil {
		return fmt.Errorf("disable LCD backlight PWM: %w", err)
	}
	return nil
}
