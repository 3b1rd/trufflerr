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
	adjustable bool   // LEFT/RIGHT edit this value instead of navigating back
	cancel     func() // reset temporary confirmation state when focus changes
}

type menuPage struct {
	title string
	items []*menuItem
	sel   int
	top   int
}

type ui struct {
	ctl              *Controller
	title            string
	items            []*menuItem
	pages            []menuPage
	sel, top         int
	notice           string
	noticeAt         time.Time
	storageStatsAt   time.Time
	storageFileCount int
	storageBytes     int64
	storageStatsOK   bool
}

func staticIcon(ic *icon) func() *icon { return func() *icon { return ic } }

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
		hint: "RIGHT/OK:open folder", children: children,
	}
}

func newUI(ctl *Controller) *ui {
	u := &ui{ctl: ctl, title: "HOME"}
	captureItems := []*menuItem{
		{
			icon: func() *icon {
				if ctl.CaptureFileOpen() && ctl.Running() {
					return iconPause
				}
				return iconPlay
			},
			label: "Capture",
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
				if a != actPress {
					return
				}
				if ctl.CaptureFileOpen() {
					ctl.ToggleRunning()
					return
				}
				if _, err := ctl.StartNewFile(); err != nil {
					u.setNotice("START ERROR")
					log.Printf("start capture: %v", err)
					return
				}
				u.invalidateStorageStats()
				u.setNotice("RECORDING")
			},
			hint: "RIGHT/OK:start or pause/resume",
		},
		u.confirmItem(iconExit, "Save & stop", func() {
			_, n, err := ctl.SaveAndStop()
			if err != nil {
				u.setNotice("SAVE ERROR")
				log.Printf("save and stop: %v", err)
				return
			}
			u.invalidateStorageStats()
			u.setNotice(fmt.Sprintf("SAVED %s", formatCount(n)))
		}),
		{
			icon: staticIcon(iconPlay), label: "New file",
			value: func() string {
				if ctl.CaptureFileOpen() {
					return "SAVE FIRST"
				}
				return "START"
			},
			do: func(a action) {
				if a != actPress {
					return
				}
				if ctl.CaptureFileOpen() {
					u.setNotice("SAVE CURRENT FILE FIRST")
					return
				}
				_, err := ctl.StartNewFile()
				if err != nil {
					u.setNotice("START ERROR")
					log.Printf("start new capture: %v", err)
					return
				}
				u.invalidateStorageStats()
				u.setNotice("RECORDING")
			},
			hint: "RIGHT/OK:start new file",
		},
		{icon: staticIcon(iconBars), label: "Packets", value: func() string { return formatCount(ctl.Packets()) }},
		{icon: staticIcon(iconFolder), label: "File since", value: func() string { return pcapDisplayTime(currentCapturePath()) }},
	}

	radioItems := []*menuItem{
		{icon: staticIcon(iconWifi), label: "Interface", value: ctl.Interface, hint: "selected at startup"},
		{
			icon: staticIcon(iconRadio), label: "Channels", value: ctl.ChannelLabel, adjustable: true,
			do: func(a action) {
				if a == actLeft {
					ctl.CycleChannels(-1)
				} else {
					ctl.CycleChannels(+1)
				}
			},
			hint: "LEFT/RIGHT:change",
		},
		{
			icon: staticIcon(iconClock), label: "Dwell", adjustable: true,
			value: func() string { return fmt.Sprintf("%dms", ctl.Dwell().Milliseconds()) },
			do: func(a action) {
				if a == actLeft {
					ctl.AdjustDwell(-1)
				} else if a == actRight {
					ctl.AdjustDwell(+1)
				}
			},
			hint: "LEFT/RIGHT:change",
		},
	}

	filterItems := []*menuItem{
		u.filterItem(iconCheck, "Drop ACK", func(c *FilterConfig) *bool { return &c.DropAck }),
		u.filterItem(iconRTS, "Drop RTS", func(c *FilterConfig) *bool { return &c.DropRTS }),
		u.filterItem(iconCTS, "Drop CTS", func(c *FilterConfig) *bool { return &c.DropCTS }),
		u.filterItem(iconGrid, "Drop BlockAck", func(c *FilterConfig) *bool { return &c.DropBlockAck }),
		u.filterItem(iconNull, "Drop Null", func(c *FilterConfig) *bool { return &c.DropNullData }),
		{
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
			hint: "LEFT/RIGHT:change",
		},
	}

	storageItems := []*menuItem{
		{icon: staticIcon(iconFolder), label: "PCAP files", value: func() string {
			count, _, ok := u.storageStats()
			if !ok {
				return "n/a"
			}
			return strconv.Itoa(count)
		}},
		{icon: staticIcon(iconBars), label: "PCAP usage", value: func() string {
			_, size, ok := u.storageStats()
			if !ok {
				return "n/a"
			}
			return formatStorageBytes(size)
		}},
		{icon: staticIcon(iconFolder), label: "Directory", value: func() string { return storage.PcapDir }},
	}
	systemItems := []*menuItem{
		folder("Storage", iconFolder, storageItems...),
		u.confirmItem(iconExit, "Exit", func() { ctl.RequestExit(false) }),
		u.confirmItem(iconPower, "Power off", func() { ctl.RequestExit(true) }),
	}

	u.items = []*menuItem{
		folder("Capture", iconFolder, captureItems...),
		folder("Radio", iconRadio, radioItems...),
		folder("Filters", iconFilter, filterItems...),
		folder("System", iconSettings, systemItems...),
	}
	return u
}

func (u *ui) invalidateStorageStats() {
	u.storageStatsAt = time.Time{}
}

// storageStats is refreshed at most once every five seconds so a large
// capture directory never gets walked on every LCD redraw.
func (u *ui) storageStats() (int, int64, bool) {
	if !u.storageStatsAt.IsZero() && time.Since(u.storageStatsAt) < 5*time.Second {
		return u.storageFileCount, u.storageBytes, u.storageStatsOK
	}
	entries, err := os.ReadDir(storage.PcapDir)
	if err != nil {
		u.storageStatsAt = time.Now()
		u.storageStatsOK = false
		return 0, 0, false
	}
	var count int
	var size int64
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".pcapng" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		count++
		size += info.Size()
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
	if len(name) < len("20060102_150405") {
		return ""
	}
	started, err := time.ParseInLocation("20060102_150405", name[:15], time.Local)
	if err != nil {
		return ""
	}
	return started.Format("15:04")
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
		hint: "RIGHT/OK:toggle",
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
				return "press again"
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
		hint:   "RIGHT/OK twice",
	}
}

func (u *ui) enter(it *menuItem) {
	u.pages = append(u.pages, menuPage{title: u.title, items: u.items, sel: u.sel, top: u.top})
	back := &menuItem{icon: staticIcon(iconBack), label: "Back", hint: "LEFT:back", do: func(a action) {
		if a == actPress {
			u.back()
		}
	}}
	u.title = it.label
	u.items = append([]*menuItem{back}, it.children...)
	u.sel, u.top = 0, 0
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
	u.title, u.items, u.sel, u.top = last.title, last.items, last.sel, last.top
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
		if !u.ctl.CaptureFileOpen() {
			_, err := u.ctl.StartNewFile()
			if err != nil {
				u.setNotice("START ERROR")
				log.Printf("KEY1 new file: %v", err)
			} else {
				u.invalidateStorageStats()
				u.setNotice("RECORDING")
			}
		} else {
			u.ctl.ToggleRunning()
		}
	}
}

func (u *ui) act(a action) {
	if u.sel < 0 || u.sel >= len(u.items) {
		return
	}
	it := u.items[u.sel]
	if a == actPress && len(it.children) > 0 {
		u.enter(it)
		return
	}
	if it.do != nil {
		it.do(a)
	}
}

func (u *ui) render(c *canvas) {
	c.clear(colBG)
	c.fillRect(0, 0, lcdW, hdrH-1, colHeader)
	c.fillRect(0, hdrH-1, lcdW, 1, colTealDim)
	header := "TRUFFLERR"
	if u.title != "HOME" {
		header = u.title
	}
	c.text(8, 4, header, colTeal)
	status := "SAVED"
	if u.ctl.CaptureFileOpen() {
		status = "PAUSE"
		if u.ctl.Running() {
			status = "REC"
			if ch := u.ctl.Channel(); ch > 0 {
				status += fmt.Sprintf(" CH%d", ch)
			}
		}
	}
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
		c.text(34, y+(rowH-glyphH)/2, it.label, colTeal)
		if it.value != nil {
			col := colTealDim
			if selected {
				col = colTeal
			}
			c.textRight(226, y+(rowH-glyphH)/2, it.value(), col)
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
	footer := ""
	if u.notice != "" && time.Since(u.noticeAt) < 3*time.Second {
		footer = u.notice
	} else if u.sel >= 0 && u.sel < len(u.items) {
		footer = u.items[u.sel].hint
	}
	c.text(8, footerY+2, footer, colTealDim)
	k1 := "K1:new file"
	if u.ctl.CaptureFileOpen() {
		k1 = "K1:pause"
		if !u.ctl.Running() {
			k1 = "K1:start"
		}
	}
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

func startLCD(ctl *Controller) error {
	chip, err := openGPIOChip("/dev/gpiochip0")
	if err != nil {
		return fmt.Errorf("gpio: %w", err)
	}
	panel, err := newLCD(chip)
	if err != nil {
		chip.Close()
		return err
	}
	events := make(chan button, 16)
	stop := make(chan struct{})
	if err := watchButtons(chip, events, stop); err != nil {
		panel.Close()
		chip.Close()
		return err
	}

	u := newUI(ctl)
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
			panel.text((lcdW-textWidth(ln))/2, y, ln, colTeal)
			y += 24
		}
		if err := panel.flush(); err != nil {
			log.Printf("lcd flush: %v", err)
		}
	}
	lcdMessagePtr.Store(&message)

	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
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
			case <-tick.C:
				draw()
			}
		}
	}()
	return nil
}
