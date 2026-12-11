// iface_setup.go
//
// Capture-interface discovery and Wi-Fi monitor-mode setup. The program
// enumerates cfg80211 Wi-Fi adapters and Ethernet ARPHRD_ETHER devices;
// only Wi-Fi interfaces are passed through `ip`/`iw` monitor-mode setup.
// A USB Wi-Fi adapter is preferred by default when one is available.
//
// This still shells out to `ip` and `iw` rather than driving nl80211/
// rtnetlink directly: it runs once at startup and keeps the mode changes
// visible through standard Linux tools while debugging on the target Pi.
package app

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// wifiInterface is the shared record for a capture interface discovered
// under /sys/class/net. The historical type name is retained to avoid
// churn in the existing Wi-Fi setup and UI code.
const (
	interfaceKindWiFi     = "wifi"
	interfaceKindEthernet = "ethernet"
)

type wifiInterface struct {
	Name   string
	Driver string // best-effort; "" if it couldn't be resolved
	IsUSB  bool
	Kind   string // wifi or ethernet; kept on the same record for the LCD selector
}

// discoverWifiInterfaces lists interfaces under /sys/class/net that
// have a phy80211 subdirectory (the standard sysfs marker for "this
// is a cfg80211/nl80211 wireless device", true for both USB dongles
// and onboard radios like brcmfmac). Interfaces without it (eth0,
// lo, usb0 if it's actually a USB-ethernet gadget, etc.) are not
// included.
func discoverWifiInterfaces() ([]wifiInterface, error) {
	const netClassDir = "/sys/class/net"
	entries, err := os.ReadDir(netClassDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", netClassDir, err)
	}

	var out []wifiInterface
	for _, e := range entries {
		name := e.Name()
		phyPath := filepath.Join(netClassDir, name, "phy80211")
		if _, err := os.Stat(phyPath); err != nil {
			continue // not a wireless interface
		}
		out = append(out, wifiInterface{
			Name:   name,
			Driver: resolveDriver(name),
			IsUSB:  isUSBInterface(name),
			Kind:   interfaceKindWiFi,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// discoverEthernetInterfaces lists non-wireless Ethernet layer-2 interfaces.
// It intentionally excludes loopback and non-Ethernet link types; bridges,
// VLAN devices, veth pairs and USB Ethernet adapters remain valid capture targets.
func discoverEthernetInterfaces() ([]wifiInterface, error) {
	return discoverEthernetInterfacesAt("/sys/class/net")
}

func discoverEthernetInterfacesAt(netClassDir string) ([]wifiInterface, error) {
	entries, err := os.ReadDir(netClassDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", netClassDir, err)
	}
	var out []wifiInterface
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" {
			continue
		}
		if _, err := os.Stat(filepath.Join(netClassDir, name, "phy80211")); err == nil {
			continue // a wireless interface is enumerated by discoverWifiInterfaces
		}
		kindBytes, err := os.ReadFile(filepath.Join(netClassDir, name, "type"))
		if err != nil {
			continue
		}
		linkType, err := strconv.Atoi(strings.TrimSpace(string(kindBytes)))
		if err != nil || linkType != 1 { // ARPHRD_ETHER
			continue
		}
		out = append(out, wifiInterface{
			Name: name, Driver: resolveDriver(name), IsUSB: isUSBInterface(name),
			Kind: interfaceKindEthernet,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// discoverCaptureInterfaces combines Wi-Fi monitor-capable interfaces and
// ordinary Ethernet interfaces for the startup selector.
func discoverCaptureInterfaces() ([]wifiInterface, error) {
	wireless, err := discoverWifiInterfaces()
	if err != nil {
		return nil, err
	}
	ethernet, err := discoverEthernetInterfaces()
	if err != nil {
		return nil, err
	}
	out := append(wireless, ethernet...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// resolveDriver reads the /sys/class/net/<name>/device/driver symlink
// and returns its target's base name (e.g. "ath9k_htc", "brcmfmac").
// Returns "" if it can't be resolved — this is informational only,
// never fatal.
func resolveDriver(name string) string {
	driverLink := filepath.Join("/sys/class/net", name, "device", "driver")
	target, err := os.Readlink(driverLink)
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// isUSBInterface reports whether the interface's device sits behind
// a USB bus, by checking the device's bus (subsystem symlink) and, as
// a fallback, the fully resolved /sys/class/net/<name>/device path
// (it contains "/usb" for dongles). PCI and
// SDIO devices (the Pi's onboard brcmfmac, most laptop cards) resolve
// through /sys/devices/platform/... or /sys/devices/pci.../ instead
// and never match.
func isUSBInterface(name string) bool {
	devPath := filepath.Join("/sys/class/net", name, "device")
	// Best signal: the device's bus. .../device/subsystem -> /sys/bus/usb
	// for a dongle, /sys/bus/sdio (or mmc) for the Pi's onboard radio.
	if sub, err := filepath.EvalSymlinks(filepath.Join(devPath, "subsystem")); err == nil {
		return filepath.Base(sub) == "usb"
	}
	// Fallback: fully resolve the device symlink. os.Readlink alone
	// returns a RELATIVE target like "../../../1-1.2:1.0", which has
	// no "/usb" in it — that was why USB adapters were never detected.
	resolved, err := filepath.EvalSymlinks(devPath)
	if err != nil {
		return false
	}
	return strings.Contains(resolved, "/usb")
}

// chooseInterfaceInteractive prints the discovered interfaces,
// recommends a USB one as the default (first USB interface found, in
// Name order; falls back to the first interface overall if none are
// USB), and reads the user's choice from stdin. An empty line accepts
// the recommended default. Returns an error only on an I/O failure
// reading stdin or an out-of-range/unrecognized answer — not on "no
// interfaces found", which is the caller's problem (it falls back to
// whatever -iface says).
func chooseInterfaceInteractive(ifaces []wifiInterface, preferred string) (string, error) {
	if len(ifaces) == 0 {
		return "", fmt.Errorf("no capture interfaces found under /sys/class/net")
	}

	defaultIdx := startupDefaultInterfaceIndex(ifaces, preferred)

	fmt.Println("capture interfaces found:")
	for i, w := range ifaces {
		marker := "  "
		recommend := ""
		if i == defaultIdx {
			recommend = " (default)"
		} else if w.IsUSB {
			recommend = " (USB)"
		}
		if i == defaultIdx {
			marker = "->"
		}
		driver := w.Driver
		if driver == "" {
			driver = "unknown driver"
		}
		kind := "ETH"
		if w.Kind == interfaceKindWiFi || w.Kind == "" {
			kind = "WIFI"
		}
		fmt.Printf("%s [%d] %s (%s, %s)%s\n", marker, i+1, w.Name, kind, driver, recommend)
	}
	fmt.Printf("select interface [%d, %s]: ", defaultIdx+1, ifaces[defaultIdx].Name)

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return ifaces[defaultIdx].Name, nil
	}

	// Accept either a list number or a typed interface name.
	if n, convErr := strconv.Atoi(line); convErr == nil {
		if n < 1 || n > len(ifaces) {
			return "", fmt.Errorf("choice %d out of range (1-%d)", n, len(ifaces))
		}
		return ifaces[n-1].Name, nil
	}
	for _, w := range ifaces {
		if w.Name == line {
			return w.Name, nil
		}
	}
	return "", fmt.Errorf("unrecognized interface %q", line)
}

// setMonitorMode runs the three `ip`/`iw` commands that used to be a
// manual pre-step: take the interface down, switch its type to
// monitor, bring it back up. Each command's combined output is
// included in the returned error so a failure (e.g. "Device or
// resource busy" because NetworkManager still has it, or because
// the process isn't running as root) is immediately actionable
// instead of a bare exit-status error.
func setMonitorMode(iface string) error {
	steps := [][]string{
		{"ip", "link", "set", iface, "down"},
		{"iw", "dev", iface, "set", "type", "monitor"},
		{"ip", "link", "set", iface, "up"},
	}
	for _, args := range steps {
		cmd := exec.Command(args[0], args[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
