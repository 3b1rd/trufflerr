package app

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

// chooseInterfaceAtStartup keeps boot fully unattended when there is
// no terminal: a saved Wi-Fi preference wins, then USB Wi-Fi, other Wi-Fi,
// and finally Ethernet. A saved Ethernet preference is ignored for the
// automatic timeout default when Wi-Fi is available. On a Pi with the LCD HAT it
// shows a real selector and auto-confirms
// the highlighted choice after a short boot window.
func chooseInterfaceAtStartup(ifaces []wifiInterface, preferred string, lcdEnabled bool, rotation int, splashEnabled bool) (string, error) {
	if len(ifaces) == 0 {
		return "", fmt.Errorf("no capture interfaces found under /sys/class/net")
	}
	if lcdEnabled {
		chosen, err := chooseInterfaceOnLCD(ifaces, preferred, rotation, splashEnabled)
		if err == nil {
			return chosen, nil
		}
		log.Printf("LCD interface selector unavailable: %v", err)
	}
	if stdinIsInteractive() {
		return chooseInterfaceInteractive(ifaces, preferred)
	}
	idx := startupDefaultInterfaceIndex(ifaces, preferred)
	selected := ifaces[idx]
	kind := "Ethernet"
	if selected.Kind == interfaceKindWiFi || selected.Kind == "" {
		kind = "Wi-Fi"
	}
	log.Printf("headless startup: using %s interface %s", kind, selected.Name)
	return selected.Name, nil
}

func startupDefaultInterfaceIndex(ifaces []wifiInterface, preferred string) int {
	for i, iface := range ifaces {
		if iface.Name == preferred && (iface.Kind == interfaceKindWiFi || iface.Kind == "") {
			return i
		}
	}
	return recommendedInterfaceIndex(ifaces, "")
}

func stdinIsInteractive() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func recommendedInterfaceIndex(ifaces []wifiInterface, preferred string) int {
	for i, iface := range ifaces {
		if iface.Name == preferred {
			return i
		}
	}
	// Keep the established Wi-Fi-first startup behavior when both kinds
	// are present: prefer a USB Wi-Fi adapter, then any Wi-Fi adapter.
	for i, iface := range ifaces {
		if iface.IsUSB && (iface.Kind == interfaceKindWiFi || iface.Kind == "") {
			return i
		}
	}
	for i, iface := range ifaces {
		if iface.Kind == interfaceKindWiFi || iface.Kind == "" {
			return i
		}
	}
	// In Ethernet-only or explicit -mode=ethernet startup, still prefer
	// a USB NIC when one is available, otherwise take the first entry.
	for i, iface := range ifaces {
		if iface.IsUSB {
			return i
		}
	}
	return 0
}

// chooseInterfaceOnLCD owns the panel only during setup. Once a choice
// is confirmed, it closes all GPIO/SPI handles so the normal menu can
// initialize them after the monitor socket is ready.
func chooseInterfaceOnLCD(ifaces []wifiInterface, preferred string, rotation int, splashEnabled bool) (string, error) {
	chip, err := openGPIOChip("/dev/gpiochip0")
	if err != nil {
		return "", fmt.Errorf("gpio: %w", err)
	}
	panel, err := newLCD(chip)
	if err != nil {
		chip.Close()
		return "", fmt.Errorf("lcd: %w", err)
	}
	defer chip.Close()
	defer panel.Close()
	if err := panel.SetRotation(rotation); err != nil {
		return "", fmt.Errorf("LCD rotation: %w", err)
	}
	if err := showStartupSplash(panel, splashEnabled); err != nil {
		return "", fmt.Errorf("startup splash: %w", err)
	}

	events := make(chan button, 16)
	stop := make(chan struct{})
	if err := watchButtons(chip, events, stop, func() int { return rotation }); err != nil {
		return "", err
	}
	defer close(stop)

	selected := startupDefaultInterfaceIndex(ifaces, preferred)
	visibleTop := 0
	bootTimeout := 10 * time.Second
	if len(ifaces) == 1 {
		bootTimeout = 5 * time.Second
	}
	deadlineAt := time.Now().Add(bootTimeout)
	deadline := time.NewTimer(bootTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	draw := func() {
		for selected < visibleTop {
			visibleTop = selected
		}
		if selected >= visibleTop+8 {
			visibleTop = selected - 7
		}
		panel.clear(colBG)
		panel.fillRect(0, 0, lcdW, hdrH-1, colHeader)
		panel.fillRect(0, hdrH-1, lcdW, 1, colTealDim)
		panel.text(8, 4, "SELECT INTERFACE", colTeal)
		secondsLeft := int(time.Until(deadlineAt).Seconds() + 0.99)
		if secondsLeft < 0 {
			secondsLeft = 0
		}
		panel.canvas.textRight(lcdW-8, 4, fmt.Sprintf("AUTO %02d", secondsLeft), colTeal)
		for i := 0; i < visibleRows; i++ {
			idx := visibleTop + i
			if idx >= len(ifaces) {
				break
			}
			iface := ifaces[idx]
			y := listY + i*rowH
			if idx == selected {
				panel.fillRect(0, y, 232, rowH, colSel)
				panel.fillRect(0, y, 3, rowH, colTeal)
			}
			ifaceIcon := iconEthernet
			if iface.Kind == interfaceKindWiFi || iface.Kind == "" {
				ifaceIcon = iconWifi
			}
			panel.icon(10, y+4, ifaceIcon, colTeal)
			panel.text(34, y+4, iface.Name, colTeal)
			kind := "ETH"
			if iface.Kind == interfaceKindWiFi {
				kind = "WIFI"
				if iface.IsUSB {
					kind = "USB WIFI"
				}
			} else if iface.Driver != "" {
				kind = "ETH " + strings.ToUpper(iface.Driver)
			}
			if len(kind) > 8 {
				kind = kind[:8]
			}
			panel.canvas.textRight(226, y+4, kind, colTealDim)
		}
		panel.fillRect(0, footerY-1, lcdW, 1, colTealDim)
		panel.text(8, footerY+2, "UP/DN SELECT  RIGHT/OK", colTealDim)
		if err := panel.flush(); err != nil {
			log.Printf("lcd selector flush: %v", err)
		}
	}
	draw()
	for {
		select {
		case b := <-events:
			switch b {
			case btnUp:
				selected = (selected - 1 + len(ifaces)) % len(ifaces)
			case btnDown:
				selected = (selected + 1) % len(ifaces)
			case btnRight, btnPress, btnKey1:
				return ifaces[selected].Name, nil
			}
			draw()
		case <-tick.C:
			draw()
		case <-deadline.C:
			return ifaces[selected].Name, nil
		}
	}
}

func showStartupSplashOnLCD(rotation int) error {
	chip, err := openGPIOChip("/dev/gpiochip0")
	if err != nil {
		return fmt.Errorf("gpio: %w", err)
	}
	defer chip.Close()
	panel, err := newLCD(chip)
	if err != nil {
		return fmt.Errorf("lcd: %w", err)
	}
	defer panel.Close()
	if err := panel.SetRotation(rotation); err != nil {
		return fmt.Errorf("LCD rotation: %w", err)
	}
	return showStartupSplash(panel, true)
}
