package app

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

type startupLCDSession struct {
	chip  *gpioChip
	panel *lcd
}

// chooseInterfaceAtStartup keeps boot fully unattended when there is
// no terminal: a saved Wi-Fi preference wins, then USB Wi-Fi, other Wi-Fi,
// and finally Ethernet. A saved Ethernet preference is ignored for the
// automatic timeout default when Wi-Fi is available. On a Pi with the LCD HAT it
// shows a real selector and auto-confirms
// the highlighted choice after a short boot window.
func chooseInterfaceAtStartup(ifaces []wifiInterface, preferred string, lcdEnabled bool, rotation int, splashEnabled bool, brightness int) (string, *startupLCDSession, error) {
	if len(ifaces) == 0 {
		return "", nil, fmt.Errorf("no capture interfaces found under /sys/class/net")
	}
	if lcdEnabled {
		chosen, session, err := chooseInterfaceOnLCD(ifaces, preferred, rotation, splashEnabled, brightness)
		if err == nil {
			return chosen, session, nil
		}
		log.Printf("LCD interface selector unavailable: %v", err)
	}
	if stdinIsInteractive() {
		chosen, err := chooseInterfaceInteractive(ifaces, preferred)
		return chosen, nil, err
	}
	idx := startupDefaultInterfaceIndex(ifaces, preferred)
	selected := ifaces[idx]
	kind := "Ethernet"
	if selected.Kind == interfaceKindWiFi || selected.Kind == "" {
		kind = "Wi-Fi"
	}
	log.Printf("headless startup: using %s interface %s", kind, selected.Name)
	return selected.Name, nil, nil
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

// chooseInterfaceOnLCD leaves the display initialized so the menu can take
// over the same framebuffer without a visible panel reset.
func chooseInterfaceOnLCD(ifaces []wifiInterface, preferred string, rotation int, splashEnabled bool, brightness int) (string, *startupLCDSession, error) {
	chip, err := openGPIOChip("/dev/gpiochip0")
	if err != nil {
		return "", nil, fmt.Errorf("gpio: %w", err)
	}
	panel, err := newLCD(chip)
	if err != nil {
		chip.Close()
		return "", nil, fmt.Errorf("lcd: %w", err)
	}
	keepOpen := false
	defer func() {
		if !keepOpen {
			panel.Close()
			chip.Close()
		}
	}()
	if err := panel.SetBrightness(brightness); err != nil {
		return "", nil, fmt.Errorf("LCD brightness: %w", err)
	}
	if err := panel.SetRotation(rotation); err != nil {
		return "", nil, fmt.Errorf("LCD rotation: %w", err)
	}
	if err := showStartupSplash(panel, splashEnabled); err != nil {
		return "", nil, fmt.Errorf("startup splash: %w", err)
	}

	events := make(chan button, 16)
	stop := make(chan struct{})
	done, err := watchButtonsAsync(chip, events, stop, func() int { return rotation })
	if err != nil {
		return "", nil, err
	}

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
			kind := "ETH"
			if iface.Kind == interfaceKindWiFi {
				kind = "WIFI"
				if iface.IsUSB {
					kind = "USB WIFI"
				}
			} else if iface.Driver != "" {
				kind = "ETH " + strings.ToUpper(iface.Driver)
			}
			name, kind := fitRow(iface.Name, kind)
			panel.text(rowTextX, y+4, name, colTeal)
			panel.canvas.textRight(rowValueRight, y+4, kind, colTealDim)
		}
		panel.fillRect(0, footerY-1, lcdW, 1, colTealDim)
		panel.text(8, footerY+2, "UP/DN SELECT  RIGHT/OK", colTealDim)
		if err := panel.flush(); err != nil {
			log.Printf("lcd selector flush: %v", err)
		}
	}
	draw()
	chosen := ""
	selectionComplete := false
	for {
		if selectionComplete {
			break
		}
		select {
		case b := <-events:
			switch b {
			case btnUp:
				selected = (selected - 1 + len(ifaces)) % len(ifaces)
			case btnDown:
				selected = (selected + 1) % len(ifaces)
			case btnRight, btnPress, btnKey1:
				chosen = ifaces[selected].Name
				selectionComplete = true
			}
			if !selectionComplete {
				draw()
			}
		case <-tick.C:
			draw()
		case <-deadline.C:
			chosen = ifaces[selected].Name
			selectionComplete = true
		}
	}
	close(stop)
	<-done
	keepOpen = true
	return chosen, &startupLCDSession{chip: chip, panel: panel}, nil
}

func showStartupSplashOnLCD(rotation int, brightness int) error {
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
	if err := panel.SetBrightness(brightness); err != nil {
		return fmt.Errorf("LCD brightness: %w", err)
	}
	if err := panel.SetRotation(rotation); err != nil {
		return fmt.Errorf("LCD rotation: %w", err)
	}
	return showStartupSplash(panel, true)
}
