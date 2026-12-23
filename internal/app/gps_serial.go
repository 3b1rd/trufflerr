package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Auto is opt-in because a serial port can be shared with other equipment.
func gpsBaudRates(setting string) ([]int, error) {
	rates := []int{gpsBaudRate, 4800, 38400, 115200, 57600, 19200}
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "":
		return rates[:1], nil
	case "auto":
		return rates, nil
	}
	for _, rate := range rates {
		if strconv.Itoa(rate) == strings.TrimSpace(setting) {
			return []int{rate}, nil
		}
	}
	return nil, fmt.Errorf("invalid TRUFFLERR_GPS_BAUD %q (use auto or %v)", setting, rates)
}

func findGPSDevice() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("TRUFFLERR_GPS_DEVICE")); configured != "" {
		info, err := os.Stat(configured)
		if err != nil {
			return "", fmt.Errorf("TRUFFLERR_GPS_DEVICE=%q: %w", configured, err)
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			return "", fmt.Errorf("TRUFFLERR_GPS_DEVICE=%q is not a device node", configured)
		}
		return configured, nil
	}
	var candidates []string
	if entries, err := os.ReadDir("/dev/serial/by-id"); err == nil {
		for _, entry := range entries {
			path := filepath.Join("/dev/serial/by-id", entry.Name())
			if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				candidates = append(candidates, path)
			}
		}
	}
	for _, pattern := range []string{"/dev/ttyACM*", "/dev/ttyUSB*"} {
		paths, _ := filepath.Glob(pattern)
		for _, path := range paths {
			if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				candidates = append(candidates, path)
			}
		}
	}
	sort.Strings(candidates)
	if len(candidates) == 0 {
		return "", nil
	}
	return candidates[0], nil
}

func openGPSDevice(ctx context.Context, device string, baud int) (*os.File, error) {
	// VK-172/u-blox 7 receivers normally emit NMEA at 9600 8N1. stty is
	// available on the target Linux image and avoids a new serial dependency.
	cmd := exec.CommandContext(ctx, "stty", "-F", device, strconv.Itoa(baud), "raw", "-echo", "cs8", "-cstopb", "-parenb", "-crtscts")
	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("configure %s with stty: %w (%s)", device, err, strings.TrimSpace(string(output)))
	}
	file, err := os.OpenFile(device, os.O_RDONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", device, err)
	}
	return file, nil
}

var errGPSNoData = errors.New("no valid NMEA received")

func (g *gpsMonitor) readNMEA(ctx context.Context, file *os.File, auto bool) error {
	var line []byte
	lastValid := time.Now()
	buffer := make([]byte, 512)
	timeout := gpsNoDataTimeout
	if auto {
		timeout = 4 * time.Second
	}

	fd := int(file.Fd())
	for ctx.Err() == nil {
		if time.Since(lastValid) > timeout {
			return errGPSNoData
		}
		pollFD := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(pollFD, 1000)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("poll GPS serial device: %w", err)
		}
		if ready == 0 {
			continue
		}
		if pollFD[0].Revents&unix.POLLIN == 0 {
			return fmt.Errorf("GPS serial device reported poll flags 0x%x", pollFD[0].Revents)
		}
		n, err := unix.Read(fd, buffer)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			return fmt.Errorf("read GPS serial device: %w", err)
		}
		if n == 0 {
			return io.EOF
		}
		for _, ch := range buffer[:n] {
			switch ch {
			case '$':
				line = append(line[:0], ch)
			case '\n', '\r':
				if len(line) > 0 && g.processNMEALine(string(line)) {
					lastValid = time.Now()
					timeout = gpsNoDataTimeout
				}
				line = line[:0]
			default:
				if len(line) >= 256 {
					line = line[:0]
				} else if len(line) > 0 {
					line = append(line, ch)
				}
			}
		}
	}
	return ctx.Err()
}
