package app

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

// chooseInterfaceAtStartup keeps boot fully unattended when there is
// no terminal: saved preference first, then the recommended USB radio.
// On a Pi with the LCD HAT it shows a real selector and auto-confirms
// the highlighted choice after a short boot window.
func chooseInterfaceAtStartup(ifaces []wifiInterface, preferred string, lcdEnabled bool) (string, error) {
	if len(ifaces) == 0 {
		return "", fmt.Errorf("no wireless interfaces found under /sys/class/net")
	}
	if lcdEnabled {
		chosen, err := chooseInterfaceOnLCD(ifaces, preferred)
		if err == nil {
			return chosen, nil
		}
		log.Printf("LCD interface selector unavailable: %v", err)
	}
	if stdinIsInteractive() {
		return chooseInterfaceInteractive(ifaces, preferred)
	}
	for _, iface := range ifaces {
		if iface.Name == preferred {
			log.Printf("headless startup: using saved wireless interface %s", preferred)
			return preferred, nil
		}
	}
	for _, iface := range ifaces {
		if iface.IsUSB {
			log.Printf("headless startup: using first USB wireless interface %s", iface.Name)
			return iface.Name, nil
		}
	}
	log.Printf("headless startup: using first available wireless interface %s", ifaces[0].Name)
	return ifaces[0].Name, nil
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
func chooseInterfaceOnLCD(ifaces []wifiInterface, preferred string) (string, error) {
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

	events := make(chan button, 16)
	stop := make(chan struct{})
	if err := watchButtons(chip, events, stop); err != nil {
		return "", err
	}
	defer close(stop)

	selected := recommendedInterfaceIndex(ifaces, preferred)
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
		panel.text(8, 4, "SELECT RADIO", colTeal)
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
			panel.icon(10, y+4, iconWifi, colTeal)
			panel.text(34, y+4, iface.Name, colTeal)
			kind := strings.ToUpper(iface.Driver)
			if iface.IsUSB {
				kind = "USB"
			}
			if kind == "" {
				kind = "RADIO"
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
