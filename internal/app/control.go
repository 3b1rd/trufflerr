// control.go
//
// Controller is the runtime knob panel shared by the capture loop,
// the channel hopper and the LCD UI: pause/resume, channel set, dwell
// time and the kernel BPF filter. The CLI flags only provide initial
// values; after start-up everything is changed through here, so the
// UI never touches package globals directly.
//
// Pause is enforced twice: the kernel filter is swapped for a
// drop-everything program (so a paused Pi Zero does no work per
// frame), and handleFrame also checks captureRunning for frames
// already sitting in the ring.
package app

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// captureRunning gates handleFrame. powerOffAfterExit tells the
// shutdown handler to run `systemctl poweroff` once files are flushed.
var (
	captureRunning    atomic.Bool
	powerOffAfterExit atomic.Bool
)

const (
	dwellMin  = 100 * time.Millisecond
	dwellMax  = 2000 * time.Millisecond
	dwellStep = 50 * time.Millisecond

	minLenMax  = 64
	minLenStep = 2

	lcdBrightnessStep = 10
)

// chanPreset is a selectable channel set: several channels = hop,
// exactly one = locked on that channel.
type chanPreset struct {
	label    string
	channels []int
}

func formatChannels(chs []int) string {
	if len(chs) == 1 {
		return "lock " + strconv.Itoa(chs[0])
	}
	consecutive := len(chs) >= 3
	for i := 1; i < len(chs); i++ {
		if chs[i] != chs[i-1]+1 {
			consecutive = false
		}
	}
	if consecutive {
		return fmt.Sprintf("hop %d-%d", chs[0], chs[len(chs)-1])
	}
	parts := make([]string, len(chs))
	for i, c := range chs {
		parts[i] = strconv.Itoa(c)
	}
	return "hop " + strings.Join(parts, ",")
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func seqChannels(from, to int) []int {
	out := make([]int, 0, to-from+1)
	for c := from; c <= to; c++ {
		out = append(out, c)
	}
	return out
}

// buildChannelPresets puts the CLI-provided set first, then the usual
// 2.4 GHz hop sets, then every single channel as a lock.
func buildChannelPresets(initial []int) []chanPreset {
	var sets [][]int
	add := func(s []int) {
		for _, have := range sets {
			if equalInts(have, s) {
				return
			}
		}
		sets = append(sets, s)
	}
	add(append([]int(nil), initial...))
	add([]int{1, 6, 11})
	add(seqChannels(1, 11))
	add(seqChannels(1, 13))
	for c := 1; c <= 13; c++ {
		add([]int{c})
	}
	presets := make([]chanPreset, len(sets))
	for i, s := range sets {
		presets[i] = chanPreset{label: formatChannels(s), channels: s}
	}
	return presets
}

// Controller holds the live capture settings.
type Controller struct {
	mu                 sync.Mutex
	fd                 int // capture socket, -1 until attachSocket
	filterOK           bool
	filter             FilterConfig
	dwell              time.Duration
	presets            []chanPreset
	preset             int
	iface              string // active interface; socket and hopper remain bound to this
	ifaceKind          string // active capture link type: wifi or ethernet
	selectedIface      string // persisted selection for the next process start
	selectedKind       string
	interfaces         []wifiInterface
	theme              string
	monochrome         bool
	invertColors       bool
	rotation           int
	brightness         int
	splashEnabled      bool
	gpsGeotagging      bool
	gpsEnabled         bool
	gpsToggleMu        sync.Mutex
	onChange           func()
	onRotation         func(int) error
	onBrightness       func(int) error
	onInterfaceRestart func() error
	onServiceRestart   func() error
	gps                *gpsMonitor
}

func newController(iface string, channels []int, dwell time.Duration, filter FilterConfig) *Controller {
	captureRunning.Store(false)
	return &Controller{
		fd:            -1,
		filter:        filter,
		dwell:         dwell,
		brightness:    lcdBrightnessMax,
		presets:       buildChannelPresets(channels),
		iface:         iface,
		ifaceKind:     interfaceKindWiFi,
		selectedIface: iface,
		selectedKind:  interfaceKindWiFi,
		theme:         "Teal",
		rotation:      0,
		splashEnabled: true,
		gpsGeotagging: true,
		gpsEnabled:    true,
		gps:           newGPSMonitor(),
	}
}

// attachSocket is called once the capture socket exists. filterOK is
// false when the interface is not radiotap (the BPF offsets would be
// wrong), in which case filter settings are shown but not applied.
func (c *Controller) attachSocket(fd int, filterOK bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fd = fd
	c.filterOK = filterOK
	c.applyLocked()
}

// applyLocked pushes the current run/filter state to the kernel.
func (c *Controller) applyLocked() {
	if c.fd < 0 {
		return
	}
	var err error
	switch {
	case !captureRunning.Load():
		err = attachDropAll(c.fd)
	case c.filterOK:
		err = attachFilter(c.fd, c.filter)
	default:
		err = detachFilter(c.fd)
	}
	if err != nil {
		log.Printf("applying socket filter: %v", err)
	}
}

func (c *Controller) Running() bool { return captureRunning.Load() }

// GPSStatus returns the health and current position status of the attached GPS receiver.
func (c *Controller) GPSStatus() GPSStatus {
	if c == nil || c.gps == nil {
		return newGPSMonitor().Snapshot()
	}
	return c.gps.Snapshot()
}

func (c *Controller) SetRunning(on bool) {
	if on && !captureFileOpen() {
		return
	}
	if on && (captureStorageLow.Load() || captureWriteFailed.Load()) {
		return
	}
	c.mu.Lock()
	captureRunning.Store(on)
	c.applyLocked()
	c.mu.Unlock()
}

func (c *Controller) ToggleRunning() { c.SetRunning(!c.Running()) }

func (c *Controller) FilterAvailable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.filterOK
}

func (c *Controller) Filter() FilterConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.filter
}

// UpdateFilter edits the filter config and re-applies it live.
func (c *Controller) UpdateFilter(edit func(*FilterConfig)) {
	c.mu.Lock()
	edit(&c.filter)
	c.applyLocked()
	c.mu.Unlock()
	c.notifyChange()
}

func (c *Controller) Dwell() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dwell
}

// AdjustDwell moves the dwell time by steps of dwellStep, clamped.
func (c *Controller) AdjustDwell(steps int) {
	c.mu.Lock()
	d := c.dwell + time.Duration(steps)*dwellStep
	if d < dwellMin {
		d = dwellMin
	}
	if d > dwellMax {
		d = dwellMax
	}
	c.dwell = d
	c.mu.Unlock()
	c.notifyChange()
}

func (c *Controller) ChannelLabel() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.presets[c.preset].label
}

func (c *Controller) ChannelPresets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	labels := make([]string, 0, len(c.presets))
	for _, preset := range c.presets {
		labels = append(labels, preset.label)
	}
	return labels
}

func (c *Controller) SetChannelPreset(label string) bool {
	c.mu.Lock()
	changed := false
	for index, preset := range c.presets {
		if preset.label == label {
			changed = c.preset != index
			c.preset = index
			break
		}
	}
	c.mu.Unlock()
	if changed {
		c.notifyChange()
	}
	for _, preset := range c.ChannelPresets() {
		if preset == label {
			return true
		}
	}
	return false
}

func (c *Controller) SetDwellMS(milliseconds int) bool {
	if milliseconds < int(dwellMin.Milliseconds()) {
		milliseconds = int(dwellMin.Milliseconds())
	}
	if milliseconds > int(dwellMax.Milliseconds()) {
		milliseconds = int(dwellMax.Milliseconds())
	}
	milliseconds = ((milliseconds + 25) / 50) * 50
	c.mu.Lock()
	changed := c.dwell != time.Duration(milliseconds)*time.Millisecond
	c.dwell = time.Duration(milliseconds) * time.Millisecond
	c.mu.Unlock()
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) InterfaceOptions() []wifiInterface {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]wifiInterface(nil), c.interfaces...)
}

func (c *Controller) SelectInterface(name string) error {
	if captureRunning.Load() || captureFileOpen() {
		return fmt.Errorf("pause and save the active capture before changing interfaces")
	}
	changed := false
	c.mu.Lock()
	for _, iface := range c.interfaces {
		if iface.Name == name {
			kind := normalizeInterfaceKind(iface.Kind)
			changed = c.selectedIface != iface.Name || c.selectedKind != kind
			c.selectedIface = iface.Name
			c.selectedKind = kind
			c.mu.Unlock()
			if changed {
				c.notifyChange()
			}
			return nil
		}
	}
	c.mu.Unlock()
	return fmt.Errorf("capture interface %q is unavailable", name)
}

// CycleChannels steps through the channel presets, wrapping around.
func (c *Controller) CycleChannels(dir int) {
	c.mu.Lock()
	n := len(c.presets)
	c.preset = ((c.preset+dir)%n + n) % n
	c.mu.Unlock()
	c.notifyChange()
}

func (c *Controller) snapshot() (chs []int, dwell time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.presets[c.preset].channels, c.dwell
}

// Packets is the number of frames written to the pcapng so far.
func (c *Controller) Packets() uint64 { return atomic.LoadUint64(&packetsWritten) }

func (c *Controller) Interface() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selectedIface
}

func (c *Controller) InterfaceKind() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ifaceKind
}

func (c *Controller) SelectedInterfaceLabel() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	kind := "WIFI"
	if c.selectedKind == interfaceKindEthernet {
		kind = "ETH"
	}
	return c.selectedIface + " " + kind
}

// SetInterfaceKind records the kind of the active socket and saved selection.
func (c *Controller) SetInterfaceKind(kind string) {
	kind = normalizeInterfaceKind(kind)
	c.mu.Lock()
	c.ifaceKind = kind
	c.selectedKind = kind
	c.mu.Unlock()
}

// SetInterfaces records all discovered capture interfaces for the LCD selector.
// A selection is persisted for the next launch rather than hot-swapped.
func (c *Controller) SetInterfaces(ifaces []wifiInterface) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.interfaces = append(c.interfaces[:0], ifaces...)
}

// CycleInterface changes the saved startup interface. A closed capture file
// is required: pausing alone is not sufficient because the file may still
// be open and accepting frames when capture resumes.
func (c *Controller) CycleInterface(dir int) bool {
	if dir == 0 || captureRunning.Load() || captureFileOpen() {
		return false
	}
	c.mu.Lock()
	if len(c.interfaces) < 2 {
		c.mu.Unlock()
		return false
	}
	idx := 0
	for i, iface := range c.interfaces {
		if iface.Name == c.selectedIface {
			idx = i
			break
		}
	}
	n := len(c.interfaces)
	idx = ((idx+dir)%n + n) % n
	c.selectedIface = c.interfaces[idx].Name
	c.selectedKind = normalizeInterfaceKind(c.interfaces[idx].Kind)
	c.mu.Unlock()
	c.notifyChange()
	return true
}

func (c *Controller) InterfaceChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selectedIface != c.iface || normalizeInterfaceKind(c.selectedKind) != normalizeInterfaceKind(c.ifaceKind)
}

func (c *Controller) SetOnInterfaceRestart(fn func() error) {
	c.mu.Lock()
	c.onInterfaceRestart = fn
	c.mu.Unlock()
}

func (c *Controller) RequestInterfaceRestart() error {
	if captureRunning.Load() || captureFileOpen() {
		return fmt.Errorf("save and stop the active capture before changing interfaces")
	}
	if !c.InterfaceChanged() {
		return fmt.Errorf("the selected interface has not changed")
	}
	c.mu.Lock()
	restart := c.onInterfaceRestart
	c.mu.Unlock()
	if restart == nil {
		return fmt.Errorf("service restart is unavailable")
	}
	return restart()
}

func (c *Controller) SetOnServiceRestart(fn func() error) {
	c.mu.Lock()
	c.onServiceRestart = fn
	c.mu.Unlock()
}

// RequestServiceRestart asks systemd to restart the application service.
// The normal SIGTERM shutdown path flushes and closes the active capture.
func (c *Controller) RequestServiceRestart() error {
	c.mu.Lock()
	restart := c.onServiceRestart
	c.mu.Unlock()
	if restart == nil {
		return fmt.Errorf("service restart is unavailable")
	}
	return restart()
}

func (c *Controller) CaptureFileOpen() bool   { return captureFileOpen() }
func (c *Controller) CaptureFileName() string { return currentCaptureName() }

// SaveAndStop disables the socket filter first, waits for all in-flight
// frames, flushes indexes and closes the current pcapng file.
func (c *Controller) SaveAndStop() (string, uint64, error) {
	c.SetRunning(false)
	return closeCaptureFile()
}

// StartNewFile opens a fresh timestamped file before enabling reception.
func (c *Controller) StartNewFile() (string, error) {
	if captureFileOpen() {
		return "", errCaptureAlreadyOpen
	}
	if c.InterfaceChanged() {
		return "", fmt.Errorf("the selected interface has changed; restart the service before recording")
	}
	path := takeInitialCapturePath(c.Interface())
	linkType := uint16(linkTypeIEEE80211Radiotap)
	if c.InterfaceKind() == interfaceKindEthernet {
		linkType = linkTypeEthernet
	}
	if err := openCaptureFileWithLinkType(path, linkType); err != nil {
		return "", err
	}
	resetPacketLedger()
	resetNetworkOverview()
	c.SetRunning(true)
	return path, nil
}

func (c *Controller) SetOnChange(fn func()) {
	c.mu.Lock()
	c.onChange = fn
	c.mu.Unlock()
}

func (c *Controller) notifyChange() {
	c.mu.Lock()
	fn := c.onChange
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *Controller) Theme() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.theme == "" {
		return "Teal"
	}
	return c.theme
}

// SetTheme changes only the LCD palette. It does not alter capture state.
func (c *Controller) SetTheme(name string) bool {
	if !validTheme(name) {
		return false
	}
	c.mu.Lock()
	changed := c.theme != name
	c.theme = name
	inverted := c.invertColors
	monochrome := c.monochrome
	c.mu.Unlock()
	applyAppearance(name, inverted, monochrome)
	if changed {
		c.notifyChange()
	}
	return true
}

func (c *Controller) InvertColors() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.invertColors
}

func (c *Controller) Monochrome() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.monochrome
}

func (c *Controller) SetMonochrome(enabled bool) bool {
	c.mu.Lock()
	changed := c.monochrome != enabled
	c.monochrome = enabled
	theme := c.theme
	inverted := c.invertColors
	c.mu.Unlock()
	applyAppearance(theme, inverted, enabled)
	if changed {
		c.notifyChange()
	}
	return changed
}

// SetInvertColors applies a software-inverted LCD palette and persists the setting.
func (c *Controller) SetInvertColors(enabled bool) bool {
	c.mu.Lock()
	changed := c.invertColors != enabled
	c.invertColors = enabled
	theme := c.theme
	monochrome := c.monochrome
	c.mu.Unlock()
	applyAppearance(theme, enabled, monochrome)
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) CycleTheme(dir int) string {
	if dir == 0 {
		return c.Theme()
	}
	c.mu.Lock()
	idx := 0
	for i, name := range themeNames {
		if name == c.theme {
			idx = i
			break
		}
	}
	idx = ((idx+dir)%len(themeNames) + len(themeNames)) % len(themeNames)
	c.theme = themeNames[idx]
	name := c.theme
	inverted := c.invertColors
	monochrome := c.monochrome
	c.mu.Unlock()
	applyAppearance(name, inverted, monochrome)
	c.notifyChange()
	return name
}

func (c *Controller) Rotation() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return normalizeRotation(c.rotation)
}

func (c *Controller) SetRotation(degrees int) bool {
	degrees = normalizeRotation(degrees)
	c.mu.Lock()
	changed := c.rotation != degrees
	c.rotation = degrees
	apply := c.onRotation
	c.mu.Unlock()
	if apply != nil {
		if err := apply(degrees); err != nil {
			log.Printf("applying LCD rotation: %v", err)
		}
	}
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) SplashEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.splashEnabled
}

func (c *Controller) SetSplashEnabled(enabled bool) bool {
	c.mu.Lock()
	changed := c.splashEnabled != enabled
	c.splashEnabled = enabled
	c.mu.Unlock()
	if changed {
		c.notifyChange()
	}
	return changed
}

// LiveMonitor reports whether idle (not recording) frames are analysed in
// memory for the Analyzer, Session and Wi-Fi views.
func (c *Controller) LiveMonitor() bool { return liveMonitorEnabled() }

// SetLiveMonitor toggles idle in-memory analysis and persists the choice.
func (c *Controller) SetLiveMonitor(enabled bool) bool {
	changed := liveMonitorOff.Swap(!enabled) == enabled
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) CycleRotation(dir int) int {
	if dir == 0 {
		return c.Rotation()
	}
	c.mu.Lock()
	idx := normalizeRotation(c.rotation) / 90
	idx = ((idx+dir)%4 + 4) % 4
	c.rotation = idx * 90
	degrees := c.rotation
	apply := c.onRotation
	c.mu.Unlock()
	if apply != nil {
		if err := apply(degrees); err != nil {
			log.Printf("applying LCD rotation: %v", err)
		}
	}
	c.notifyChange()
	return degrees
}

func (c *Controller) SetOnRotationChange(fn func(int) error) {
	c.mu.Lock()
	c.onRotation = fn
	c.mu.Unlock()
}

func (c *Controller) Brightness() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return normalizeBrightness(c.brightness)
}

func (c *Controller) SetBrightness(percent int) bool {
	percent = normalizeBrightness(percent)
	c.mu.Lock()
	changed := c.brightness != percent
	c.brightness = percent
	apply := c.onBrightness
	c.mu.Unlock()
	if apply != nil {
		if err := apply(percent); err != nil {
			log.Printf("applying LCD brightness: %v", err)
		}
	}
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) AdjustBrightness(steps int) int {
	if steps == 0 {
		return c.Brightness()
	}
	returnValue := c.Brightness() + steps*lcdBrightnessStep
	c.SetBrightness(returnValue)
	return c.Brightness()
}

func (c *Controller) SetOnBrightnessChange(fn func(int) error) {
	c.mu.Lock()
	c.onBrightness = fn
	c.mu.Unlock()
}

// GPSEnabled reports whether the receiver monitor and GPS-dependent features
// are enabled. Its value is persisted with the other application settings.
func (c *Controller) GPSEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gpsEnabled
}

// SetGPSEnabled starts or stops the serial receiver monitor. Disabling GPS
// also suspends geotag writes, while preserving the independent geotagging
// preference so it is restored when GPS is enabled again.
func (c *Controller) SetGPSEnabled(enabled bool) bool {
	c.gpsToggleMu.Lock()
	defer c.gpsToggleMu.Unlock()

	c.mu.Lock()
	changed := c.gpsEnabled != enabled
	c.gpsEnabled = enabled
	geotagging := c.gpsGeotagging
	monitor := c.gps
	c.mu.Unlock()

	if enabled {
		if monitor != nil {
			monitor.Start()
		}
		setCaptureGPSGeotagging(geotagging)
	} else {
		setCaptureGPSGeotagging(false)
		if monitor != nil {
			monitor.Stop()
		}
	}
	if changed {
		c.notifyChange()
	}
	return changed
}

// GPSGeotaggingEnabled reports the saved user preference. The effective
// capture setting is additionally gated by GPSEnabled.
func (c *Controller) GPSGeotaggingEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gpsGeotagging
}

// SetGPSGeotaggingEnabled toggles geotagging without stopping the GPS receiver.
func (c *Controller) SetGPSGeotaggingEnabled(enabled bool) bool {
	c.gpsToggleMu.Lock()
	defer c.gpsToggleMu.Unlock()
	c.mu.Lock()
	changed := c.gpsGeotagging != enabled
	c.gpsGeotagging = enabled
	effective := c.gpsEnabled && enabled
	c.mu.Unlock()
	setCaptureGPSGeotagging(effective)
	if changed {
		c.notifyChange()
	}
	return changed
}

func (c *Controller) Settings() AppSettings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return AppSettings{
		Interface:            c.selectedIface,
		InterfaceType:        normalizeInterfaceKind(c.selectedKind),
		Channels:             append([]int(nil), c.presets[c.preset].channels...),
		DwellMS:              int(c.dwell.Milliseconds()),
		Filter:               c.filter,
		Theme:                c.theme,
		Monochrome:           c.monochrome,
		InvertColors:         c.invertColors,
		Rotation:             normalizeRotation(c.rotation),
		Brightness:           normalizeBrightness(c.brightness),
		SplashEnabled:        c.splashEnabled,
		GPSGeotaggingEnabled: c.gpsGeotagging,
		GPSEnabled:           c.gpsEnabled,

		LiveMonitorDisabled: !liveMonitorEnabled(),
	}
}

// Channel is the channel the hopper last switched to (0 = none yet).
func (c *Controller) Channel() int { return int(atomic.LoadInt32(&currentChannel)) }

// RequestExit asks the normal shutdown path (the SIGTERM handler in
// main) to flush everything and exit, optionally powering off after.
func (c *Controller) RequestExit(powerOff bool) {
	powerOffAfterExit.Store(powerOff)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		log.Printf("exit request: %v", err)
	}
}

// hopLoop switches channels for the lifetime of the process. It reads
// the channel set and dwell time fresh every iteration, so UI changes
// take effect on the next hop. A single-channel set is "locked": the
// channel is set once and then left alone. While paused, no hopping.
func (c *Controller) hopLoop() {
	idx := 0
	for {
		if c.InterfaceKind() != interfaceKindWiFi {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if !captureRunning.Load() {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		chs, dwell := c.snapshot()
		if len(chs) == 0 {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ch := chs[idx%len(chs)]
		idx++
		if len(chs) == 1 && c.Channel() == ch {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		cmd := exec.Command("iw", "dev", c.iface, "set", "channel", strconv.Itoa(ch))
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("channel hop to %d failed: %v (%s)", ch, err, out)
		} else {
			atomic.StoreInt32(&currentChannel, int32(ch))
		}
		time.Sleep(dwell)
	}
}

// attachDropAll installs a program that rejects every frame; used
// while paused so the kernel does the discarding.
func attachDropAll(fd int) error {
	prog := []unix.SockFilter{{Code: bpfRET | bpfK, K: 0}}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fmt.Errorf("SO_ATTACH_FILTER (drop all): %w", err)
	}
	return nil
}
