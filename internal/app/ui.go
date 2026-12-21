package app

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"trufflerr/internal/storage"
)

var (
	colBG      = rgb565(0, 0, 0)
	colTeal    = rgb565(0, 210, 196)
	colTealDim = rgb565(0, 140, 132)
	colSel     = rgb565(0, 52, 52)
	colHeader  = rgb565(0, 30, 30)
)

const (
	hdrH        = 24
	listY       = 26
	rowH        = 24
	visibleRows = 8
	listH       = rowH * visibleRows
	footerY     = 220

	// Horizontal layout (the font is 8 px wide on a 240 px panel).
	rowTextX      = 34                             // label start, right of the icon
	rowValueRight = 226                            // value right edge, left of the scrollbar
	rowGlyphs     = (rowValueRight - rowTextX) / 8 // characters shared by label and value
	screenGlyphs  = (lcdW - 16) / glyphW           // characters across header/footer

	confirmWindow = 3 * time.Second
)

type action int

const (
	actLeft action = iota
	actRight
	actPress
)

type menuItem struct {
	icon       func() *icon
	label      string
	value      func() string
	do         func(a action)
	hint       string
	children   []*menuItem
	childrenFn func() []*menuItem // rebuild dynamic folders when they are opened
	adjustable bool               // LEFT/RIGHT edit this value instead of navigating back
	cancel     func()             // reset temporary confirmation state when focus changes
}

type menuPage struct {
	title  string
	items  []*menuItem
	sel    int
	top    int
	reload func() []*menuItem
}

type ui struct {
	ctl                    *Controller
	title                  string
	items                  []*menuItem
	pages                  []menuPage
	reload                 func() []*menuItem // rebuilds the open page, nil for static pages
	sel, top               int
	notice                 string
	noticeAt               time.Time
	storageStatsAt         time.Time
	storageFileCount       int
	storageBytes           int64
	storageStatsOK         bool
	networkStatsAt         time.Time
	networkCounts          [6]int
	networkInterfaceFilter string
	filterMode             string
	webUI                  *webUIServer
	plugins                *pluginManager
	pluginDone             chan pluginCompletion
	apSort                 APSort
	key3RestartAt          time.Time
}

func staticIcon(ic *icon) func() *icon { return func() *icon { return ic } }

// interfaceIcon follows the selected capture interface, so a Wi-Fi adapter
// is drawn as Wi-Fi and a wired port as Ethernet.
func interfaceIcon(ctl *Controller) func() *icon {
	return func() *icon {
		if ctl.InterfaceKind() == interfaceKindWiFi {
			return iconWifi
		}
		return iconEthernet
	}
}

// emptyRow is the placeholder row of an empty list.
func emptyRow(label, value string) *menuItem {
	return &menuItem{icon: staticIcon(iconDot), label: label, value: func() string { return value }}
}

// errorRow is the placeholder row of a list that could not be read.
func errorRow(label string) *menuItem {
	return &menuItem{icon: staticIcon(iconWarn), label: label, value: func() string { return "ERR" }}
}

func formatCount(n uint64) string {
	switch {
	case n < 10000:
		return strconv.FormatUint(n, 10)
	case n < 1000000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	default:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	}
}

func folder(label string, ic *icon, children ...*menuItem) *menuItem {
	return &menuItem{
		icon: staticIcon(ic), label: label, value: func() string { return "OPEN" },
		hint: "OK:open", children: children,
	}
}

func (u *ui) startOrToggleCapture() {
	ctl := u.ctl
	open := ctl.CaptureFileOpen()
	if captureStorageLow.Load() {
		if open {
			u.setNotice("LOW DISK - SAVE CAPTURE")
		} else {
			u.setNotice("LOW DISK - FREE SPACE")
		}
		return
	}
	if open && captureWriteFailed.Load() {
		u.setNotice("WRITE ERROR - SAVE CAPTURE")
		return
	}
	if open {
		ctl.ToggleRunning()
		return
	}
	if ctl.InterfaceChanged() {
		u.setNotice("RESTART REQUIRED")
		return
	}
	if _, err := ctl.StartNewFile(); err != nil {
		u.setNotice("START ERROR")
		log.Printf("start capture: %v", err)
		return
	}
	u.invalidateStorageStats()
	u.setNotice("RECORDING")
}

// captureStatus is the short state word shown in the header and on the
// Capture row of the home screen.
func (u *ui) captureStatus() string {
	ctl := u.ctl
	if !ctl.CaptureFileOpen() {
		if currentCapturePath() != "" {
			return "SAVED"
		}
		return "IDLE"
	}
	if captureWriteFailed.Load() {
		return "ERROR"
	}
	if ctl.Running() {
		status := "REC"
		if ch := ctl.Channel(); ch > 0 && ctl.InterfaceKind() == interfaceKindWiFi {
			status += fmt.Sprintf(" CH%d", ch)
		}
		return status
	}
	if captureStorageLow.Load() {
		return "LOW DISK"
	}
	return "PAUSE"
}

func (u *ui) captureControlItem() *menuItem {
	ctl := u.ctl
	return &menuItem{
		icon: func() *icon {
			if ctl.CaptureFileOpen() && ctl.Running() {
				return iconPause
			}
			return iconPlay
		},
		label: "Start / Pause",
		value: func() string {
			if !ctl.CaptureFileOpen() {
				return "READY"
			}
			if ctl.Running() {
				return "RUN"
			}
			return "PAUSED"
		},
		do: func(a action) {
			if a == actPress {
				u.startOrToggleCapture()
			}
		},
		hint: "OK:start/pause",
	}
}

// sourceFolder groups everything that decides *what is captured from*:
// the interface and, for Wi-Fi, the channel plan.
func (u *ui) sourceFolder() *menuItem {
	ctl := u.ctl
	var interfaceConfirmAt time.Time
	interfaceItem := &menuItem{
		icon: interfaceIcon(ctl), label: "Interface", adjustable: true,
		value: func() string {
			if !interfaceConfirmAt.IsZero() && time.Since(interfaceConfirmAt) < confirmWindow {
				return "PRESS AGAIN"
			}
			return ctl.SelectedInterfaceLabel()
		},
		do: func(a action) {
			if a == actLeft || a == actRight {
				interfaceConfirmAt = time.Time{}
				dir := 1
				if a == actLeft {
					dir = -1
				}
				if !ctl.CycleInterface(dir) {
					if ctl.CaptureFileOpen() || ctl.Running() {
						u.setNotice("SAVE & STOP FIRST")
					} else {
						u.setNotice("NO OTHER RADIO")
					}
					return
				}
				u.setNotice("PRESS OK TWICE TO RESTART")
				return
			}
			if a != actPress {
				return
			}
			if !ctl.InterfaceChanged() {
				interfaceConfirmAt = time.Time{}
				u.setNotice("INTERFACE UNCHANGED")
				return
			}
			if !interfaceConfirmAt.IsZero() && time.Since(interfaceConfirmAt) < confirmWindow {
				interfaceConfirmAt = time.Time{}
				if err := ctl.RequestInterfaceRestart(); err != nil {
					u.setNotice("RESTART FAILED")
					log.Printf("restart after interface change: %v", err)
					return
				}
				u.setNotice("RESTARTING...")
				return
			}
			interfaceConfirmAt = time.Now()
			u.setNotice("PRESS OK AGAIN TO CONFIRM")
		},
		cancel: func() { interfaceConfirmAt = time.Time{} },
		hint:   "L/R:pick OKx2:apply",
	}
	wifiOnly := func(otherwise string, value func() string) func() string {
		return func() string {
			if ctl.InterfaceKind() != interfaceKindWiFi {
				return otherwise
			}
			return value()
		}
	}
	channels := &menuItem{
		icon: staticIcon(iconSpectrum), label: "Channels", adjustable: true,
		value: wifiOnly("n/a", ctl.ChannelLabel),
		do: func(a action) {
			if ctl.InterfaceKind() != interfaceKindWiFi {
				return
			}
			if a == actLeft {
				ctl.CycleChannels(-1)
			} else if a == actRight {
				ctl.CycleChannels(+1)
			}
		},
		hint: "L/R:change",
	}
	dwell := &menuItem{
		icon: staticIcon(iconHourglass), label: "Dwell", adjustable: true,
		value: wifiOnly("n/a", func() string { return fmt.Sprintf("%dms", ctl.Dwell().Milliseconds()) }),
		do: func(a action) {
			if ctl.InterfaceKind() != interfaceKindWiFi {
				return
			}
			if a == actLeft {
				ctl.AdjustDwell(-1)
			} else if a == actRight {
				ctl.AdjustDwell(+1)
			}
		},
		hint: "L/R:change",
	}
	item := folder("Source", iconAntenna, interfaceItem, channels, dwell)
	item.value = ctl.Interface
	return item
}

// dropFilterFolder holds the kernel-side frame filters. They decide what
// reaches the PCAPNG file, so they live next to the capture controls.
func (u *ui) dropFilterFolder() *menuItem {
	ctl := u.ctl
	minLen := &menuItem{
		icon: staticIcon(iconRuler), label: "Min length", adjustable: true,
		value: func() string {
			if !ctl.FilterAvailable() {
				return "n/a"
			}
			if n := ctl.Filter().MinDot11Len; n > 0 {
				return fmt.Sprintf("%d B", n)
			}
			return "off"
		},
		do: func(a action) {
			if !ctl.FilterAvailable() || a == actPress {
				return
			}
			step := minLenStep
			if a == actLeft {
				step = -minLenStep
			}
			ctl.UpdateFilter(func(c *FilterConfig) {
				n := c.MinDot11Len + step
				if n < 0 {
					n = 0
				}
				if n > minLenMax {
					n = minLenMax
				}
				c.MinDot11Len = n
			})
		},
		hint: "L/R:change",
	}
	item := folder("Drop filters", iconFilter,
		u.filterItem(iconAck, "Drop ACK", func(c *FilterConfig) *bool { return &c.DropAck }),
		u.filterItem(iconRTS, "Drop RTS", func(c *FilterConfig) *bool { return &c.DropRTS }),
		u.filterItem(iconCTS, "Drop CTS", func(c *FilterConfig) *bool { return &c.DropCTS }),
		u.filterItem(iconGrid, "Drop BlockAck", func(c *FilterConfig) *bool { return &c.DropBlockAck }),
		u.filterItem(iconNull, "Drop Null", func(c *FilterConfig) *bool { return &c.DropNullData }),
		minLen,
	)
	item.value = func() string {
		if !ctl.FilterAvailable() {
			return "n/a"
		}
		cfg := ctl.Filter()
		on := 0
		for _, dropped := range []bool{cfg.DropAck, cfg.DropRTS, cfg.DropCTS, cfg.DropBlockAck, cfg.DropNullData} {
			if dropped {
				on++
			}
		}
		return fmt.Sprintf("%d ON", on)
	}
	return item
}

func (u *ui) analyzerItems() []*menuItem {
	protocolItem := &menuItem{
		icon: staticIcon(iconFilter), label: "Protocol", adjustable: true,
		value: func() string { return u.filterMode },
		do: func(a action) {
			dir := 1
			if a == actLeft {
				dir = -1
			} else if a != actRight {
				return
			}
			idx := 0
			for i, mode := range protocolFilters {
				if mode == u.filterMode {
					idx = i
					break
				}
			}
			idx = ((idx+dir)%len(protocolFilters) + len(protocolFilters)) % len(protocolFilters)
			u.filterMode = protocolFilters[idx]
		},
		hint: "L/R:filter",
	}
	// Matched count lives on the Packets row itself; the AP survey sits here
	// (it is analysis of the captured traffic) rather than under Network.
	return []*menuItem{
		u.liveMonitorItem(),
		protocolItem,
		u.packetsFolder(),
		u.wifiFolder(),
		u.sessionFolder(),
	}
}

func (u *ui) displayItems() []*menuItem {
	ctl := u.ctl
	onOff := func(on bool) string {
		if on {
			return "ON"
		}
		return "OFF"
	}
	return []*menuItem{
		{
			icon: staticIcon(iconSun), label: "Brightness", adjustable: true,
			value: func() string { return fmt.Sprintf("%d%%", ctl.Brightness()) },
			do: func(a action) {
				if a == actLeft {
					ctl.AdjustBrightness(-1)
				} else if a == actRight {
					ctl.AdjustBrightness(+1)
				}
			},
			hint: "L/R:10-100%",
		},
		{
			icon: staticIcon(iconPalette), label: "Color", adjustable: true,
			value: ctl.Theme,
			do: func(a action) {
				if a == actLeft {
					ctl.CycleTheme(-1)
				} else if a == actRight {
					ctl.CycleTheme(+1)
				}
			},
			hint: "L/R:color",
		},
		{
			icon: staticIcon(iconMono), label: "Monochrome", adjustable: true,
			value: func() string { return onOff(ctl.Monochrome()) },
			do: func(a action) {
				if a == actLeft || a == actRight || a == actPress {
					ctl.SetMonochrome(!ctl.Monochrome())
				}
			},
			hint: "OK:toggle",
		},
		{
			icon: staticIcon(iconContrast), label: "Invert colors", adjustable: true,
			value: func() string { return onOff(ctl.InvertColors()) },
			do: func(a action) {
				if a == actLeft || a == actRight || a == actPress {
					ctl.SetInvertColors(!ctl.InvertColors())
				}
			},
			hint: "OK:toggle",
		},
		{
			icon: staticIcon(iconRotate), label: "Rotation", adjustable: true,
			value: func() string { return fmt.Sprintf("%d°", ctl.Rotation()) },
			do: func(a action) {
				if a == actLeft {
					ctl.CycleRotation(-1)
				} else if a == actRight {
					ctl.CycleRotation(+1)
				}
			},
			hint: "L/R:rotate",
		},
		{
			icon: staticIcon(iconSparkle), label: "Startup splash", adjustable: true,
			value: func() string { return onOff(ctl.SplashEnabled()) },
			do: func(a action) {
				if a == actLeft || a == actRight || a == actPress {
					ctl.SetSplashEnabled(!ctl.SplashEnabled())
				}
			},
			hint: "L/R:toggle",
		},
	}
}

// filesItems groups storage readouts, capture browsing and file-management actions.
// Recording controls stay in Capture; export/delete are grouped under Last capture.
func (u *ui) filesItems() []*menuItem {
	ctl := u.ctl
	diskUsed := valueItem(iconDisk, "Disk used", func() string {
		_, size, ok := u.storageStats()
		if !ok {
			return "n/a"
		}
		return formatStorageBytes(size)
	})
	freeDisk := valueItem(iconDisk, "Free disk", func() string {
		return formatStorageBytes(int64(captureDiagnosticsSnapshot().FreeDiskBytes))
	})
	exportItem := u.confirmItem(iconExport, "Export Last", func() {
		if ctl.Running() || ctl.CaptureFileOpen() {
			u.setNotice("SAVE & STOP FIRST")
			return
		}
		path, err := exportCurrentCapture()
		if err != nil {
			u.setNotice("EXPORT ERROR")
			log.Printf("export capture: %v", err)
			return
		}
		u.invalidateStorageStats()
		u.setNotice("EXPORTED")
		log.Printf("capture exported to %s", path)
	})
	exportItem.hint = "OKx2:export copy"
	deleteItem := u.confirmItem(iconTrash, "Delete Last", func() {
		if ctl.Running() || ctl.CaptureFileOpen() {
			u.setNotice("SAVE & STOP FIRST")
			return
		}
		if err := clearCurrentCapture(); err != nil {
			u.setNotice("DELETE ERROR")
			log.Printf("delete capture: %v", err)
			return
		}
		u.invalidateStorageStats()
		u.setNotice("CAPTURE DELETED")
	})
	deleteItem.hint = "OKx2:delete file"
	lastCapture := folder("Last capture", iconDoc, exportItem, deleteItem)
	return []*menuItem{
		u.captureFilesFolder(),
		u.vendorFilesFolder(),
		lastCapture,
		diskUsed,
		freeDisk,
	}
}

// vendorFilesFolder browses the per-vendor capture indexes stored as
// by-vendor/<Vendor>.conf. Capture references open the same report browser as PCAP files.
func (u *ui) vendorFilesFolder() *menuItem {
	item := folder("By vendor", iconBuilding)
	item.value = func() string {
		files, err := storage.ListVendorConfigFiles()
		if err != nil {
			return "ERR"
		}
		return strconv.Itoa(len(files))
	}
	item.childrenFn = func() []*menuItem {
		files, err := storage.ListVendorConfigFiles()
		if err != nil {
			log.Printf("list vendor configs: %v", err)
			return []*menuItem{errorRow("Read error")}
		}
		if len(files) == 0 {
			return []*menuItem{emptyRow("No configs", "-")}
		}

		children := make([]*menuItem, 0, len(files))
		for _, name := range files {
			configName := name
			configItem := folder(compactLCDValue(configName, 23), iconBuilding)
			configItem.value = nil
			configItem.childrenFn = func() []*menuItem {
				return u.vendorConfigEntries(configName)
			}
			children = append(children, configItem)
		}
		return children
	}
	return item
}

func (u *ui) vendorConfigEntries(name string) []*menuItem {
	entries, err := storage.ReadVendorConfig(name)
	if err != nil {
		log.Printf("read vendor config %s: %v", name, err)
		return []*menuItem{errorRow("Read error")}
	}
	if len(entries) == 0 {
		return []*menuItem{emptyRow("No captures", "-")}
	}

	items := make([]*menuItem, 0, len(entries))
	activePath := ""
	if captureFileOpen() {
		activePath = filepath.Clean(currentCapturePath())
	}
	for _, capture := range entries {
		current := capture
		if current.Filename == "" || filepath.Base(current.Filename) != current.Filename ||
			!strings.EqualFold(filepath.Ext(current.Filename), ".pcapng") {
			items = append(items, &menuItem{
				icon: staticIcon(iconDoc), label: compactLCDValue(current.Filename, 23),
				value: func() string { return "INVALID" },
			})
			continue
		}

		path := filepath.Join(storage.PcapDir, current.Filename)
		if activePath != "" && filepath.Clean(path) == activePath {
			items = append(items, &menuItem{
				icon: staticIcon(iconDoc), label: compactLCDValue(current.Filename, 23),
				value: func() string { return "RECORDING" },
			})
			continue
		}

		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			items = append(items, &menuItem{
				icon: staticIcon(iconDoc), label: compactLCDValue(current.Filename, 23),
				value: func() string { return "MISSING" },
			})
			continue
		}

		file := captureFileEntry{
			Path: path, Name: current.Filename, Size: info.Size(), ModTime: info.ModTime(),
		}
		items = append(items, u.captureFileItem(file))
	}
	return items
}

func (u *ui) diagnosticsItem() *menuItem {
	return &menuItem{
		icon: staticIcon(iconPulse), label: "Diagnostics",
		do: func(a action) {
			if a == actPress {
				u.showDiagnostics()
			}
		},
		hint: "OK:health",
	}
}

func (u *ui) webUIFolder() *menuItem {
	item := folder("WebUI", iconWeb)
	item.value = func() string {
		running, _, _, _ := u.webUI.Snapshot()
		if running {
			return "ON"
		}
		return "OFF"
	}
	item.childrenFn = u.webUIItems
	return item
}

func (u *ui) webUIItems() []*menuItem {
	toggle := &menuItem{
		icon: staticIcon(iconPower), label: "WebUI server", adjustable: true,
		value: func() string {
			running, _, _, _ := u.webUI.Snapshot()
			if running {
				return "ON"
			}
			return "OFF"
		},
		do: func(a action) {
			if a != actPress && a != actLeft && a != actRight {
				return
			}
			running, _, _, _ := u.webUI.Snapshot()
			if running {
				if err := u.webUI.Stop(); err != nil {
					u.setNotice("WEBUI STOP FAILED")
					log.Printf("stop WebUI: %v", err)
				} else {
					u.setNotice("WEBUI OFF")
				}
			} else if err := u.webUI.StartAuto(u.ctl); err != nil {
				u.setNotice("WEBUI START FAILED")
				log.Printf("start WebUI on automatic interface: %v", err)
			} else {
				u.setNotice("WEBUI ON")
			}
			u.reloadPage()
		},
		hint: "OK:toggle ON/OFF",
	}
	items := []*menuItem{toggle}

	running, _, _, _ := u.webUI.Snapshot()
	if running {
		items = append(items,
			valueItem(iconNetwork, "Interface", func() string {
				_, current, _, _ := u.webUI.Snapshot()
				return current
			}),
			valueItem(iconGlobe, "IP", func() string {
				_, _, current, _ := u.webUI.Snapshot()
				return strings.TrimPrefix(current, "http://")
			}),
			valueItem(iconShield, "Access PIN", func() string {
				_, _, _, current := u.webUI.Snapshot()
				return current
			}),
		)
	}
	return items
}

func gpsMenuSummary(status GPSStatus) string {
	switch status.State {
	case "DISABLED":
		return "GPS OFF"
	case "FIX":
		return fmt.Sprintf("FIX %d SAT", status.Satellites)
	case "WEAK_FIX":
		return fmt.Sprintf("WEAK %d SAT", status.Satellites)
	case "SEARCHING":
		if status.Satellites > 0 {
			return fmt.Sprintf("SEARCH %d SAT", status.Satellites)
		}
		return "SEARCHING"
	case "INITIALIZING":
		return "INIT..."
	case "WARMING_UP":
		return "WARM UP"
	case "NO_DATA":
		return "NO DATA"
	case "STALE":
		return "STALE"
	case "DISCONNECTED":
		return "OFFLINE"
	case "ERROR":
		return "ERROR"
	default:
		return "NO DONGLE"
	}
}

func gpsFixQualityLabel(quality int) string {
	switch quality {
	case 1:
		return "GPS"
	case 2:
		return "DGPS"
	case 4:
		return "RTK FIX"
	case 5:
		return "RTK FLOAT"
	case 6:
		return "DR"
	default:
		return "NONE"
	}
}

func gpsAgeLabel(at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	age := time.Since(at)
	if age < 0 {
		age = 0
	}
	switch {
	case age < time.Minute:
		return fmt.Sprintf("%ds", int(age.Round(time.Second).Seconds()))
	case age < time.Hour:
		return fmt.Sprintf("%dm", int(age.Round(time.Minute).Minutes()))
	default:
		return at.Format("15:04")
	}
}

func (u *ui) gpsFolder() *menuItem {
	item := folder("GPS", iconGPS)
	item.value = func() string {
		if !u.ctl.GPSEnabled() {
			return "OFF"
		}
		return gpsMenuSummary(u.ctl.GPSStatus())
	}
	item.childrenFn = u.gpsItems
	return item
}

func (u *ui) gpsItems() []*menuItem {
	status := func() GPSStatus { return u.ctl.GPSStatus() }
	value := func(label string, icon *icon, format func(GPSStatus) string) *menuItem {
		return &menuItem{icon: staticIcon(icon), label: label, value: func() string { return format(status()) }}
	}
	return []*menuItem{
		{
			icon: staticIcon(iconPower), label: "GPS functions", adjustable: true,
			value: func() string {
				if u.ctl.GPSEnabled() {
					return "ON"
				}
				return "OFF"
			},
			do: func(a action) {
				if a == actLeft || a == actRight || a == actPress {
					u.ctl.SetGPSEnabled(!u.ctl.GPSEnabled())
				}
			},
			hint: "OK:toggle ON/OFF",
		},
		{
			icon: staticIcon(iconGPS), label: "Geotag captures", adjustable: true,
			value: func() string {
				if u.ctl.GPSGeotaggingEnabled() {
					return "ON"
				}
				return "OFF"
			},
			do: func(a action) {
				if a == actLeft || a == actRight || a == actPress {
					u.ctl.SetGPSGeotaggingEnabled(!u.ctl.GPSGeotaggingEnabled())
				}
			},
			hint: "OK:toggle",
		},
		value("Status", iconPulse, func(s GPSStatus) string { return gpsMenuSummary(s) }),
		value("USB link", iconPlug, func(s GPSStatus) string {
			if s.Connected {
				return "CONNECTED"
			}
			return "DISCONNECTED"
		}),
		value("Satellites", iconAntenna, func(s GPSStatus) string { return fmt.Sprintf("%d", s.Satellites) }),
		value("HDOP", iconRuler, func(s GPSStatus) string {
			if s.HDOP <= 0 {
				return "-"
			}
			return fmt.Sprintf("%.1f", s.HDOP)
		}),
		value("Lat DD", iconGlobe, func(s GPSStatus) string { return formatGPSDecimal(s.Latitude, s.HasFix) }),
		value("Lon DD", iconGlobe, func(s GPSStatus) string { return formatGPSDecimal(s.Longitude, s.HasFix) }),
		folder("Coord formats", iconGrid,
			value("Lat DDM", iconGlobe, func(s GPSStatus) string { return formatGPSDegreesMinutes(s.Latitude, true, s.HasFix) }),
			value("Lat DMS", iconGlobe, func(s GPSStatus) string { return formatGPSDegreesMinutesSeconds(s.Latitude, true, s.HasFix) }),
			value("Lon DDM", iconGlobe, func(s GPSStatus) string { return formatGPSDegreesMinutes(s.Longitude, false, s.HasFix) }),
			value("Lon DMS", iconGlobe, func(s GPSStatus) string { return formatGPSDegreesMinutesSeconds(s.Longitude, false, s.HasFix) }),
		),
		value("Device", iconPlug, func(s GPSStatus) string {
			if s.Device == "" {
				return "-"
			}
			return filepath.Base(s.Device)
		}),
		value("Fix quality", iconCheck, func(s GPSStatus) string { return gpsFixQualityLabel(s.FixQuality) }),
		value("Altitude m", iconGlobe, func(s GPSStatus) string {
			if !s.HasFix {
				return "-"
			}
			return fmt.Sprintf("%.1f m", s.AltitudeMeters)
		}),
		value("Altitude ft", iconGlobe, func(s GPSStatus) string {
			if !s.HasFix {
				return "-"
			}
			return fmt.Sprintf("%.0f ft", s.AltitudeMeters*3.280839895)
		}),
		value("Speed km/h", iconSignal, func(s GPSStatus) string {
			if !s.HasFix {
				return "-"
			}
			return fmt.Sprintf("%.1f", s.SpeedKmh)
		}),
		value("Speed mph", iconSignal, func(s GPSStatus) string {
			if !s.HasFix {
				return "-"
			}
			return fmt.Sprintf("%.1f", s.SpeedKmh/1.609344)
		}),
		value("NMEA RX", iconPacket, func(s GPSStatus) string { return formatCount(s.NMEASentences) }),
		value("Last data", iconClock, func(s GPSStatus) string { return gpsAgeLabel(s.LastMessageAt) }),
	}
}

func (u *ui) systemItems() []*menuItem {
	ctl := u.ctl
	restartItem := u.confirmItem(iconRestart, "Restart", func() { u.requestServiceRestart() })
	restartItem.hint = "OKx2/KEY3x2"
	return []*menuItem{
		restartItem,
		u.confirmItem(iconExit, "Exit", func() { ctl.RequestExit(false) }),
		u.confirmItem(iconPower, "Power off", func() { ctl.RequestExit(true) }),
	}
}

// newUI builds the menu tree. Each setting or readout lives in exactly one
// place:
//
//	Capture     start/pause, save, packet counter, Source (interface/channels), Drop filters
//	Analyzer    live monitor, protocol filter, Live packets (latest + recent), Wi-Fi APs, Session stats
//	Network     interface filter, Devices, IP Protocols (DHCP/DNS/ARP/IPv6), Connections
//	GPS         receiver status, fix quality, coordinates (DD/DDM/DMS), altitude and speed
//	Wi-Fi Guard passive checks for disconnect bursts and AP profile mismatches
//	Files       PCAP browser, by-vendor browser, last capture export/delete, disk usage
//	Management  WebUI, Diagnostics, Display, System
//	  Display   brightness, color, monochrome, invert, rotation, startup splash
//	  System    restart, exit, power off
func newUI(ctl *Controller) *ui {
	u := &ui{ctl: ctl, title: "HOME", filterMode: "ALL", networkInterfaceFilter: "ALL", webUI: newWebUIServer(), plugins: newPluginManager(*pluginsFlag), pluginDone: make(chan pluginCompletion, 16)}
	u.webUI.plugins = u.plugins

	captureItems := []*menuItem{
		u.captureControlItem(),
		u.confirmItem(iconSave, "Save Capture", func() {
			if !ctl.CaptureFileOpen() {
				u.setNotice("NO OPEN CAPTURE")
				return
			}
			_, n, err := ctl.SaveAndStop()
			if err != nil {
				u.setNotice("SAVE ERROR")
				log.Printf("save and stop: %v", err)
				return
			}
			u.invalidateStorageStats()
			u.setNotice(fmt.Sprintf("SAVED %s", formatCount(n)))
		}),
		{icon: staticIcon(iconPacket), label: "Packets", value: func() string { return formatCount(ctl.Packets()) }},
		{icon: staticIcon(iconClock), label: "Started", value: func() string { return pcapDisplayTime(currentCapturePath()) }},
		u.sourceFolder(),
		u.dropFilterFolder(),
	}

	section := func(label string, ic *icon, value func() string, children ...*menuItem) *menuItem {
		item := folder(label, ic, children...)
		item.value = value
		return item
	}
	blank := func() string { return "" }
	u.items = []*menuItem{
		section("Capture", iconRecord, u.captureStatus, captureItems...),
		section("Analyzer", iconAnalyzer, func() string { return u.filterMode }, u.analyzerItems()...),
		section("Network", iconNetwork, blank, u.networkItems()...),
		u.gpsFolder(),
		u.wifiSecurityFolder(),
		section("Files", iconFolder, blank, u.filesItems()...),
		section("Management", iconGear, blank,
			u.webUIFolder(),
			u.pluginsFolder(),
			u.diagnosticsItem(),
			section("Display", iconDisplay, ctl.Theme, u.displayItems()...),
			section("System", iconGear, blank, u.systemItems()...),
		),
	}
	return u
}

func (u *ui) captureFilesFolder() *menuItem {
	item := folder("PCAP files", iconFolder)
	item.value = func() string {
		count, _, ok := u.storageStats()
		if !ok {
			return "n/a"
		}
		return strconv.Itoa(count)
	}
	item.childrenFn = func() []*menuItem {
		files := recentCaptureFiles(0)
		if len(files) == 0 {
			return []*menuItem{emptyRow("No captures", "-")}
		}
		children := make([]*menuItem, 0, len(files))
		for _, file := range files {
			children = append(children, u.captureFileItem(file))
		}
		return children
	}
	return item
}

// compactLCDValue is kept for callers that need a hard character budget
// (for example file names, tested at 23 characters). Everything else is
// clipped at draw time by fitRow/clipText, which knows the real width.
func compactLCDValue(s string, maxRunes int) string { return clipText(s, maxRunes) }

// entry is a folder row inside a dynamic list (a device, a DNS query, a
// packet...). It omits the right-aligned "OPEN" badge so the whole row
// width is available to the text.
func entry(label string, ic *icon, children ...*menuItem) *menuItem {
	it := folder(label, ic, children...)
	it.value = nil
	return it
}

// packetsFolder merges what used to be "Latest Packet", "Packet List" and the
// "Matched" counter: the row value is the matched count, the first child is the
// live view of the newest packet and the rest are the recent matches.
func (u *ui) packetsFolder() *menuItem {
	item := folder("Live packets", iconList)
	item.value = func() string { return formatCount(packetCount(u.filterMode)) }
	item.hint = "OK:latest+recent"
	item.childrenFn = func() []*menuItem {
		items := []*menuItem{folder("Latest", iconBolt, u.packetDetailItems()...)}
		items[0].value = nil
		packets := recentPackets(u.filterMode, 8)
		if len(packets) == 0 {
			return append(items, emptyRow("No matches", "-"))
		}
		for _, packet := range packets {
			p := packet
			remote := packetEndpoint(p.DestIP, p.DestMAC)
			label := p.Protocol + " " + remote
			entry := entry(label, iconPacket, packetDetailMenu(func() (PacketInfo, bool) { return p, true })...)
			entry.value = func() string { return fmt.Sprintf("%dB", p.Length) }
			items = append(items, entry)
		}
		return items
	}
	return item
}

func (u *ui) packetDetailItems() []*menuItem {
	return packetDetailMenu(func() (PacketInfo, bool) { return latestPacket(u.filterMode) })
}

func packetDetailMenu(read func() (PacketInfo, bool)) []*menuItem {
	value := func(field func(PacketInfo) string) func() string {
		return func() string {
			p, ok := read()
			if !ok {
				return "waiting"
			}
			return field(p)
		}
	}
	return []*menuItem{
		{icon: staticIcon(iconPacket), label: "Frame", value: value(func(p PacketInfo) string { return p.Frame })},
		{icon: staticIcon(iconLayers), label: "Protocol", value: value(func(p PacketInfo) string { return p.Protocol })},
		{icon: staticIcon(iconSrc), label: "Source", value: value(func(p PacketInfo) string { return packetEndpoint(p.SourceIP, p.SourceMAC) })},
		{icon: staticIcon(iconDst), label: "Destination", value: value(func(p PacketInfo) string { return packetEndpoint(p.DestIP, p.DestMAC) })},
		{icon: staticIcon(iconPlug), label: "Ports", value: value(packetPorts)},
		{icon: staticIcon(iconTag), label: "VLAN", value: value(func(p PacketInfo) string {
			if !p.HasVLAN {
				return "n/a"
			}
			return strconv.Itoa(int(p.VLANID))
		})},
		{icon: staticIcon(iconRuler), label: "Length", value: value(func(p PacketInfo) string { return fmt.Sprintf("%d B", p.Length) })},
		{icon: staticIcon(iconSignal), label: "RSSI", value: value(func(p PacketInfo) string {
			if !p.HasRSSI {
				return "n/a"
			}
			return fmt.Sprintf("%d dBm", p.RSSI)
		})},
		{icon: staticIcon(iconSpectrum), label: "Channel", value: value(func(p PacketInfo) string {
			if p.Channel == 0 {
				return "n/a"
			}
			return strconv.Itoa(p.Channel)
		})},
		{icon: staticIcon(iconClock), label: "Seen", value: value(func(p PacketInfo) string { return p.At.Format("15:04:05") })},
	}
}

func (u *ui) invalidateStorageStats() {
	u.storageStatsAt = time.Time{}
}

// storageStats is refreshed at most once every five seconds so a large
// capture directory never gets walked on every LCD redraw. The file that is
// currently being written counts toward the size but not toward the file
// count, because the PCAP browser lists finalized files only.
func (u *ui) storageStats() (int, int64, bool) {
	if !u.storageStatsAt.IsZero() && time.Since(u.storageStatsAt) < 5*time.Second {
		return u.storageFileCount, u.storageBytes, u.storageStatsOK
	}
	active := ""
	if captureFileOpen() {
		active = filepath.Clean(currentCapturePath())
	}
	entries, err := os.ReadDir(storage.PcapDir)
	if err != nil {
		u.storageStatsAt = time.Now()
		u.storageStatsOK = false
		return 0, 0, false
	}
	var count int
	var size int64
	scan := func(dir string, entries []os.DirEntry) {
		for _, entry := range entries {
			if entry.IsDir() || strings.ToLower(filepath.Ext(entry.Name())) != ".pcapng" {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			size += info.Size()
			// GPS track sidecars are part of the capture footprint, even though
			// They are not separate PCAPNG entries in the file browser.
			if gpsInfo, gpsErr := os.Stat(filepath.Join(dir, entry.Name()+".gps.jsonl")); gpsErr == nil && gpsInfo.Mode().IsRegular() {
				size += gpsInfo.Size()
			}
			if active != "" && filepath.Clean(filepath.Join(dir, entry.Name())) == active {
				continue
			}
			count++
		}
	}
	scan(storage.PcapDir, entries)
	// Export copies live in a single dedicated subdirectory. Include them in
	// the displayed totals without recursively walking unrelated folders.
	exportDir := filepath.Join(storage.PcapDir, "exports")
	if exports, err := os.ReadDir(exportDir); err == nil {
		scan(exportDir, exports)
	}
	u.storageFileCount = count
	u.storageBytes = size
	u.storageStatsOK = true
	u.storageStatsAt = time.Now()
	return count, size, true
}

func formatStorageBytes(size int64) string {
	switch {
	case size < 1024:
		return fmt.Sprintf("%d B", size)
	case size < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(size)/1024)
	case size < 1024*1024*1024:
		return fmt.Sprintf("%.1f MB", float64(size)/(1024*1024))
	default:
		return fmt.Sprintf("%.1f GB", float64(size)/(1024*1024*1024))
	}
}

// pcapDisplayTime keeps the menu compact: timestamped capture filenames
// are represented by their local start time only. Unknown/custom names are
// deliberately not shown in the UI.
func pcapDisplayTime(path string) string {
	if path == "" {
		return ""
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))

	// New captures use YYMMDD_HHMM. Keep supporting older full-second names
	// so existing PCAPNG files continue to show their start time in the UI.
	if len(name) >= len("060102_1504") {
		if started, err := time.ParseInLocation("060102_1504", name[:11], time.Local); err == nil {
			return started.Format("15:04")
		}
	}
	if len(name) >= len("20060102_150405") {
		if started, err := time.ParseInLocation("20060102_150405", name[:15], time.Local); err == nil {
			return started.Format("15:04")
		}
	}
	return ""
}

func (u *ui) setNotice(message string) {
	u.notice = message
	u.noticeAt = time.Now()
}

// filterItem is an ON/OFF row bound to one bool of FilterConfig. ON
// means "this class of frame is dropped in the kernel".
func (u *ui) filterItem(ic *icon, label string, field func(*FilterConfig) *bool) *menuItem {
	ctl := u.ctl
	return &menuItem{
		icon: staticIcon(ic), label: label,
		value: func() string {
			if !ctl.FilterAvailable() {
				return "n/a"
			}
			cfg := ctl.Filter()
			if *field(&cfg) {
				return "ON"
			}
			return "OFF"
		},
		do: func(a action) {
			if a != actPress || !ctl.FilterAvailable() {
				return
			}
			ctl.UpdateFilter(func(c *FilterConfig) { f := field(c); *f = !*f })
		},
		hint: "OK:toggle",
	}
}

// confirmItem needs a second press within confirmWindow, so a stray
// click on the joystick cannot stop the capture or power down the Pi.
func (u *ui) confirmItem(ic *icon, label string, run func()) *menuItem {
	var armedAt time.Time
	armed := func() bool { return !armedAt.IsZero() && time.Since(armedAt) < confirmWindow }
	return &menuItem{
		icon: staticIcon(ic), label: label,
		value: func() string {
			if armed() {
				return "PRESS AGAIN"
			}
			return ""
		},
		do: func(a action) {
			if a != actPress {
				armedAt = time.Time{}
				return
			}
			if armed() {
				armedAt = time.Time{}
				run()
				return
			}
			armedAt = time.Now()
		},
		cancel: func() { armedAt = time.Time{} },
		hint:   "OK x2",
	}
}

func (u *ui) enter(it *menuItem) {
	u.cancelConfirmations()
	u.pages = append(u.pages, menuPage{title: u.title, items: u.items, sel: u.sel, top: u.top, reload: u.reload})
	back := &menuItem{icon: staticIcon(iconBack), label: "Back", hint: "L:back", do: func(a action) {
		if a == actPress {
			u.back()
		}
	}}
	u.title = it.label
	children := it.children
	if it.childrenFn != nil {
		children = it.childrenFn()
	}
	u.items = append([]*menuItem{back}, children...)
	u.reload = it.childrenFn
	u.sel, u.top = 0, 0
}

// reloadPage rebuilds the open dynamic page in place, keeping the selection.
// A row whose value reorders the list (for example the AP sort) calls it so
// the change shows at once instead of after leaving and re-entering.
func (u *ui) reloadPage() {
	if u.reload == nil || len(u.items) == 0 {
		return
	}
	u.items = append([]*menuItem{u.items[0]}, u.reload()...)
	if u.sel >= len(u.items) {
		u.sel = len(u.items) - 1
	}
	if u.top > u.sel {
		u.top = u.sel
	}
	if u.top+visibleRows > len(u.items) && u.top > 0 {
		u.top = max(0, len(u.items)-visibleRows)
	}
}

func (u *ui) cancelConfirmations() {
	for _, item := range u.items {
		if item.cancel != nil {
			item.cancel()
		}
	}
}

func (u *ui) back() {
	if len(u.pages) == 0 {
		return
	}
	u.cancelConfirmations()
	last := u.pages[len(u.pages)-1]
	u.pages = u.pages[:len(u.pages)-1]
	u.title, u.items, u.sel, u.top, u.reload = last.title, last.items, last.sel, last.top, last.reload
}

// move changes the selection by delta rows, wrapping, and scrolls so
// the selected row stays visible.
func (u *ui) move(delta int) {
	u.cancelConfirmations()
	n := len(u.items)
	if n == 0 {
		return
	}
	u.sel = ((u.sel+delta)%n + n) % n
	if u.sel < u.top {
		u.top = u.sel
	}
	if u.sel >= u.top+visibleRows {
		u.top = u.sel - visibleRows + 1
	}
}

func (u *ui) selectedItem() (*menuItem, bool) {
	if u.sel < 0 || u.sel >= len(u.items) {
		return nil, false
	}
	return u.items[u.sel], true
}

func (u *ui) handle(b button) {
	if b != btnKey3 {
		u.key3RestartAt = time.Time{}
	}
	switch b {
	case btnUp:
		u.move(-1)
	case btnDown:
		u.move(+1)
	case btnLeft:
		if current, ok := u.selectedItem(); ok && current.adjustable {
			u.act(actLeft)
		} else if len(u.pages) > 0 {
			u.back()
		}
	case btnRight:
		if current, ok := u.selectedItem(); ok && current.adjustable {
			u.act(actRight)
		} else {
			// Outside adjustable settings, RIGHT is the joystick's OK action.
			u.act(actPress)
		}
	case btnPress:
		u.act(actPress)
	case btnKey1:
		u.startOrToggleCapture()
	case btnKey2:
		if u.title == "DIAGNOSTICS" {
			u.back()
		} else {
			u.showDiagnostics()
		}
	case btnKey3:
		now := time.Now()
		if !u.key3RestartAt.IsZero() && now.Sub(u.key3RestartAt) <= confirmWindow {
			u.key3RestartAt = time.Time{}
			u.requestServiceRestart()
			return
		}
		u.key3RestartAt = now
		u.setNotice("KEY3 AGAIN: RESTART")
	}
}

// showDiagnostics opens the health page from the root menu or with KEY2.
// Verdict rows come first so a glance answers "is the capture healthy?";
// raw counters follow and the configured limits close the page.
func (u *ui) showDiagnostics() {
	u.cancelConfirmations()
	u.pages = append(u.pages, menuPage{title: u.title, items: u.items, sel: u.sel, top: u.top, reload: u.reload})
	u.reload = nil
	diagValue := func(selectValue func(captureDiagnostics) string) func() string {
		return func() string { return selectValue(captureDiagnosticsSnapshot()) }
	}
	count := func(field func(captureDiagnostics) uint64) func(captureDiagnostics) string {
		return func(d captureDiagnostics) string { return formatCount(field(d)) }
	}
	limit := func(bytes func(captureDiagnostics) uint64) func(captureDiagnostics) string {
		return func(d captureDiagnostics) string {
			if n := bytes(d); n != 0 {
				return formatStorageBytes(int64(n))
			}
			return "OFF"
		}
	}
	u.title = "DIAGNOSTICS"
	u.items = []*menuItem{
		{icon: staticIcon(iconBack), label: "Back", hint: "KEY2:back", do: func(a action) {
			if a == actPress {
				u.back()
			}
		}},
		// Verdicts first, then what went wrong, then the capture pipeline
		// (kernel -> receiver; saved packets are the Capture page's Packets
		// row), then the file and its configured limits.
		valueItem(iconCheck, "Write status", diagValue(func(d captureDiagnostics) string {
			if d.WriteFailed {
				return "FAILED"
			}
			return "OK"
		})),
		valueItem(iconDisk, "Disk guard", diagValue(func(d captureDiagnostics) string {
			if d.StorageLow {
				return "LOW"
			}
			return "OK"
		})),
		valueItem(iconDrop, "Kernel drops", diagValue(count(func(d captureDiagnostics) uint64 { return d.KernelDrops }))),
		valueItem(iconPause, "Queue freezes", diagValue(count(func(d captureDiagnostics) uint64 { return d.KernelQueueFreezes }))),
		valueItem(iconWarn, "Write errors", diagValue(count(func(d captureDiagnostics) uint64 { return d.WriteErrors }))),
		valueItem(iconNull, "Malformed ring", diagValue(count(func(d captureDiagnostics) uint64 { return d.MalformedFrames }))),
		valueItem(iconPacket, "Kernel packets", diagValue(count(func(d captureDiagnostics) uint64 { return d.KernelPackets }))),
		valueItem(iconInbox, "Frames received", diagValue(count(func(d captureDiagnostics) uint64 { return d.FramesReceived }))),
		valueItem(iconDoc, "Current file", diagValue(func(d captureDiagnostics) string { return formatStorageBytes(d.CurrentFileBytes) })),
		valueItem(iconReset, "File rollovers", diagValue(count(func(d captureDiagnostics) uint64 { return d.Rollovers }))),
		valueItem(iconRuler, "Max file", diagValue(limit(func(d captureDiagnostics) uint64 { return uint64(d.MaxFileBytes) }))),
		valueItem(iconDisk, "Min free", diagValue(limit(func(d captureDiagnostics) uint64 { return d.MinFreeBytes }))),
	}
	u.sel, u.top = 0, 0
	u.setNotice("KEY2: BACK")
}

func (u *ui) requestServiceRestart() {
	if err := u.ctl.RequestServiceRestart(); err != nil {
		u.setNotice("RESTART FAILED")
		log.Printf("restart service: %v", err)
		return
	}
	u.setNotice("RESTARTING...")
}

func (u *ui) act(a action) {
	if u.sel < 0 || u.sel >= len(u.items) {
		return
	}
	it := u.items[u.sel]
	if a == actPress && (len(it.children) > 0 || it.childrenFn != nil) {
		u.enter(it)
		return
	}
	if it.do != nil {
		it.do(a)
	}
}

// clipText shortens s to at most n characters, marking the cut with a
// single-glyph ellipsis so as much text as possible stays readable.
func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}

// fitRow makes a label and its right-aligned value share rowGlyphs
// characters without overlapping.
//
//   - Both fit: untouched.
//   - Value is reasonably short (a MAC, an IP, a count): it keeps priority
//     and the label gives way, but never below minRowLabel characters.
//   - Value is long and will be cut anyway (hostnames, IPv6, domains): the
//     space is split so the label stays readable (up to maxKeptLabel).
func fitRow(label, value string) (string, string) {
	const (
		minRowLabel  = 6
		maxKeptLabel = 10
	)
	l, v := []rune(label), []rune(value)
	if len(v) == 0 {
		return clipText(label, rowGlyphs), ""
	}
	if len(l)+1+len(v) <= rowGlyphs {
		return label, value
	}
	if len(v) <= rowGlyphs-minRowLabel-1 {
		return clipText(label, rowGlyphs-len(v)-1), value
	}
	keep := len(l)
	if keep > maxKeptLabel {
		keep = maxKeptLabel
	}
	return clipText(label, keep), clipText(value, rowGlyphs-1-keep)
}

func (u *ui) render(c *canvas) {
	c.clear(colBG)
	c.fillRect(0, 0, lcdW, hdrH-1, colHeader)
	c.fillRect(0, hdrH-1, lcdW, 1, colTealDim)
	header := "TRUFFLERR"
	if u.title != "HOME" {
		header = u.title
	}
	status := u.captureStatus()
	// Long titles (file names, endpoints) must not run into the status.
	header = clipText(header, (lcdW-16-textWidth(status))/glyphW-1)
	c.text(8, 4, header, colTeal)
	c.textRight(lcdW-8, 4, status, colTeal)

	for i := 0; i < visibleRows; i++ {
		idx := u.top + i
		if idx >= len(u.items) {
			break
		}
		it := u.items[idx]
		y := listY + i*rowH
		selected := idx == u.sel
		if selected {
			c.fillRect(0, y, 232, rowH, colSel)
			c.fillRect(0, y, 3, rowH, colTeal)
		}
		if it.icon != nil {
			c.icon(10, y+(rowH-iconSz)/2, it.icon(), colTeal)
		}
		value := ""
		if it.value != nil {
			value = it.value()
		}
		label, value := fitRow(it.label, value)
		c.text(rowTextX, y+(rowH-glyphH)/2, label, colTeal)
		if value != "" {
			col := colTealDim
			if selected {
				col = colTeal
			}
			c.textRight(rowValueRight, y+(rowH-glyphH)/2, value, col)
		}
	}

	if n := len(u.items); n > visibleRows {
		c.fillRect(236, listY, 2, listH, colSel)
		thumbH := listH * visibleRows / n
		if thumbH < 8 {
			thumbH = 8
		}
		thumbY := listY + (listH-thumbH)*u.top/(n-visibleRows)
		c.fillRect(235, thumbY, 4, thumbH, colTeal)
	}

	c.fillRect(0, footerY-1, lcdW, 1, colTealDim)
	if u.notice != "" && time.Since(u.noticeAt) < 3*time.Second {
		// A notice gets the whole footer: sharing it with the K1 hint
		// made the two texts overlap.
		c.text(8, footerY+2, clipText(u.notice, screenGlyphs), colTeal)
		return
	}
	k1 := "K1:new"
	if u.ctl.CaptureFileOpen() {
		k1 = "K1:pause"
		if !u.ctl.Running() {
			k1 = "K1:go"
		}
	}
	hint := ""
	if u.sel >= 0 && u.sel < len(u.items) {
		hint = u.items[u.sel].hint
	}
	c.text(8, footerY+2, clipText(hint, screenGlyphs-len(k1)-1), colTealDim)
	c.textRight(lcdW-8, footerY+2, k1, colTealDim)
}

// lcdMessagePtr holds the "replace the screen with a few centred
// lines" function once the LCD is running; use showLCDMessage. The
// first call also stops the menu loop. Atomic because shutdown runs
// on its own goroutine.
var lcdMessagePtr atomic.Pointer[func(lines ...string)]

func showLCDMessage(lines ...string) {
	if f := lcdMessagePtr.Load(); f != nil {
		(*f)(lines...)
	}
}

func startLCD(ctl *Controller, startup *startupLCDSession) error {
	var chip *gpioChip
	var panel *lcd
	if startup != nil {
		chip, panel = startup.chip, startup.panel
	} else {
		var err error
		chip, err = openGPIOChip("/dev/gpiochip0")
		if err != nil {
			return fmt.Errorf("gpio: %w", err)
		}
		panel, err = newLCD(chip)
		if err != nil {
			chip.Close()
			return err
		}
	}
	if err := panel.SetRotation(ctl.Rotation()); err != nil {
		panel.Close()
		chip.Close()
		return err
	}
	if err := panel.SetBrightness(ctl.Brightness()); err != nil {
		panel.Close()
		chip.Close()
		return err
	}
	ctl.SetOnRotationChange(panel.SetRotation)
	ctl.SetOnBrightnessChange(panel.SetBrightness)
	events := make(chan button, 16)
	stop := make(chan struct{})
	if err := watchButtons(chip, events, stop, func() int { return ctl.Rotation() }); err != nil {
		panel.Close()
		chip.Close()
		return err
	}

	u := newUI(ctl)
	u.render(panel.canvas)
	if err := panel.flush(); err != nil {
		log.Printf("LCD initial menu draw: %v", err)
	}
	var mu sync.Mutex
	var stopOnce sync.Once
	draw := func() {
		mu.Lock()
		defer mu.Unlock()
		u.render(panel.canvas)
		if err := panel.flush(); err != nil {
			log.Printf("lcd flush: %v", err)
		}
	}
	message := func(lines ...string) {
		stopOnce.Do(func() { close(stop) })
		mu.Lock()
		defer mu.Unlock()
		panel.clear(colBG)
		y := (lcdH - len(lines)*24) / 2
		for _, ln := range lines {
			ln = clipText(ln, lcdW/glyphW)
			panel.text((lcdW-textWidth(ln))/2, y, ln, colTeal)
			y += 24
		}
		if err := panel.flush(); err != nil {
			log.Printf("lcd flush: %v", err)
		}
	}
	lcdMessagePtr.Store(&message)

	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		draw()
		for {
			select {
			case <-stop:
				return
			case b := <-events:
				mu.Lock()
				u.handle(b)
				mu.Unlock()
				draw()
			case completion := <-u.pluginDone:
				mu.Lock()
				u.reloadPage()
				if completion.Err != nil {
					u.setNotice("PLUGIN ERROR")
				} else {
					u.setNotice("PLUGIN COMPLETE")
				}
				mu.Unlock()
				draw()
			case <-tick.C:
				draw()
			}
		}
	}()
	return nil
}
