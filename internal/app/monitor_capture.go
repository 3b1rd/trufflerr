// monitor_capture.go
//
// Trufflerr captures either 802.11 monitor-mode frames (radiotap) or
// ordinary Ethernet frames using a raw AF_PACKET socket. Wi-Fi mode can
// channel-hop; Ethernet mode stays on the selected wired interface. Build
// the command package from the repository root (implementation in internal/app):
//
//	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o build/trufflerr ./cmd/trufflerr
//
// NOTE on radiotap parsing: this version is back to a hand-rolled
// parser (no gopacket/mdlayher dependency) because two attempts at
// using third-party radiotap decoders in this conversation hit API
// mismatches I couldn't verify without a local toolchain to run `go
// doc` against. The parser below follows the public radiotap.org
// field alignment spec directly: every field is aligned to its
// *natural* size relative to the absolute start of the radiotap
// header (byte 0), not capped at 4 bytes — a bug in an earlier
// version of this file capped TSFT's alignment at 4 instead of 8,
// and treated Channel's alignment as 4 instead of 2 (it's two
// separate u16 fields, not one u32), which silently misaligned
// every field read after TSFT/Channel. That is almost certainly why
// RSSI looked pinned to one value in your earlier test run.
//
// Monitor mode is set up by the program itself (iface_setup.go). At
// startup, the LCD selector lets the user choose a radio; unattended
// boots reuse the saved preference or recommend a USB adapter. Passing
// -iface explicitly skips the selector, for scripted deployments.
//
// NOTE: this program itself calls `iw dev <iface> set channel <n>` in
// a background goroutine to hop channels, so no further manual setup
// is needed — just run it as root.
//
// Wi-Fi beacon/data parsing remains intentionally conservative and
// passive. Ethernet mode preserves full frames and adds best-effort
// Ethernet II, VLAN, ARP, IPv4/IPv6, TCP/UDP, EAPOL, LLDP, PPPoE and
// selected control-protocol classification. These decoders only annotate
// the LCD; the PCAPNG file remains the complete raw capture. Ethernet
// device/vendor sightings are indexed in SQLite and by-vendor/. Capture
// itself defaults to the TPACKET_V3 mmap ring (ring.go) instead of
// one Recvfrom per packet; pass -ring=0 to fall back to the old
// per-packet path if the ring misbehaves — see ring.go's header
// comment for exactly how unverified that path still is. A
// socket-level BPF filter (bpf_filter.go) drops control ACK/RTS/CTS/
// Block-Ack, Null/QoS-Null keepalives and runt frames in the kernel;
// see the -drop and -minlen flags.

package app

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"trufflerr/internal/storage"
)

var (
	ifaceFlag      = flag.String("iface", "", "capture interface (default: saved setting or LCD chooser)")
	modeFlag       = flag.String("mode", "auto", "capture interface type: auto, wifi, or ethernet")
	channelsFlag   = flag.String("channels", "1,6,11", "comma-separated 2.4GHz channel list to hop across")
	dwellFlag      = flag.Duration("dwell", 300*time.Millisecond, "time to stay on each channel before hopping")
	outFlag        = flag.String("out", "", "initial pcapng output path (default: pcapng/<timestamp>.pcapng)")
	configFlag     = flag.String("config", "trufflerr.json", "persistent settings path (interface and capture preferences)")
	dbFlag         = flag.String("db", "trufflerr.db", "sqlite index path (BSSID/SSID/vendor/RSSI history)")
	dropFlag       = flag.String("drop", "ack,rts,cts,blockack,null", "kernel BPF: frame classes to drop (ack,rts,cts,blockack,null,all,none)")
	minLenFlag     = flag.Int("minlen", 24, "kernel BPF: drop frames whose 802.11 part is shorter than N bytes (0 = off)")
	lcdFlag        = flag.Bool("lcd", true, "drive the Waveshare 1.3inch LCD HAT menu if present (falls back to headless when SPI/GPIO is unavailable)")
	ringFlag       = flag.Bool("ring", true, "capture via TPACKET_V3 mmap ring instead of per-packet recvfrom (set false if it misbehaves — see ring.go)")
	maxFileMiBFlag = flag.Int("max-file-mib", 128, "maximum size of each PCAPNG segment in MiB (0 disables splitting)")
	minFreeMiBFlag = flag.Int("min-free-mib", 256, "minimum free disk space in MiB before capture pauses (0 disables the guard)")
	verboseFlag    = flag.Bool("verbose", stdoutIsTerminal(), "print one console line per beacon (default: only when stdout is a terminal, so the systemd journal is not flooded)")
	pluginsFlag    = flag.String("plugins", "plugins", "directory containing external plugins")
	versionFlag    = flag.Bool("version", false, "print version and exit")
)

// currentChannel is updated by the hopper goroutine and read (best
// effort, no strict sync needed for a debug print) by the capture
// loop for logging context.
var (
	currentChannel         int32
	globalIndexDB          *storage.IndexDB
	activeCaptureInterface string
)

// stdoutIsTerminal reports whether stdout is an interactive terminal.
func stdoutIsTerminal() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS)
	return err == nil
}

const ethPAll = 0x0003 // ETH_P_ALL: catch every frame on the interface

func htons(i uint16) uint16 {
	return (i<<8)&0xff00 | i>>8
}

func Run() {
	if err := waitForRestartParent(); err != nil {
		log.Printf("restart handoff: %v", err)
		os.Exit(1)
	}
	flag.Parse()
	if *versionFlag {
		fmt.Printf("trufflerr %s\n", releaseVersion)
		return
	}
	if *maxFileMiBFlag < 0 || *minFreeMiBFlag < 0 {
		log.Fatal("-max-file-mib and -min-free-mib must be zero or greater")
	}
	configureCaptureStorage(int64(*maxFileMiBFlag)*1024*1024, uint64(*minFreeMiBFlag)*1024*1024)
	resetCaptureDiagnostics()

	settings, err := loadSettings(*configFlag)
	if err != nil {
		log.Printf("settings unavailable; using defaults: %v", err)
		settings = &settingsStore{path: *configFlag, data: AppSettings{SplashEnabled: true, Brightness: lcdBrightnessMax, GPSGeotaggingEnabled: true, GPSEnabled: true}}
	}
	// Startup screens are rendered before the main controller exists.
	// Apply persisted appearance settings before opening the LCD.
	applyInitialAppearance(settings.data.Theme, settings.data.InvertColors, settings.data.Monochrome)
	skipSelectorOnce, consumeErr := settings.consumeInterfaceSelectorSkip()
	if consumeErr != nil {
		log.Printf("could not consume one-time interface selector skip; showing selector: %v", consumeErr)
		skipSelectorOnce = false
	} else if skipSelectorOnce {
		log.Printf("one-time startup interface selector skip consumed")
	}

	provided := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { provided[f.Name] = true })
	if !provided["channels"] && len(settings.data.Channels) > 0 {
		*channelsFlag = formatChannelList(settings.data.Channels)
	}
	if !provided["dwell"] && settings.data.DwellMS > 0 {
		*dwellFlag = time.Duration(settings.data.DwellMS) * time.Millisecond
	}

	channels, err := parseChannels(*channelsFlag)
	if err != nil {
		log.Fatalf("channel list: %v", err)
	}

	if settings.loaded {
		if !provided["drop"] {
			*dropFlag = dropListFromConfig(settings.data.Filter)
		}
		if !provided["minlen"] {
			*minLenFlag = settings.data.Filter.MinDot11Len
		}
	}
	filterCfg, err := parseFilterFlags(*dropFlag, *minLenFlag)
	if err != nil {
		log.Fatalf("filter flags: %v", err)
	}

	ifaces, discErr := discoverCaptureInterfaces()
	if discErr != nil {
		log.Fatalf("auto-discovering capture interfaces: %v", discErr)
	}
	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if mode != "auto" && mode != interfaceKindWiFi && mode != interfaceKindEthernet {
		log.Fatalf("invalid -mode %q (use auto, wifi, or ethernet)", *modeFlag)
	}
	if mode != "auto" {
		filtered := make([]wifiInterface, 0, len(ifaces))
		for _, candidate := range ifaces {
			if candidate.Kind == mode {
				filtered = append(filtered, candidate)
			}
		}
		ifaces = filtered
	}
	if len(ifaces) == 0 {
		log.Fatalf("no capture interfaces found for mode %q", mode)
	}
	iface := *ifaceFlag
	var startupLCD *startupLCDSession
	if iface != "" {
		if *lcdFlag && settings.data.SplashEnabled {
			if err := showStartupSplashOnLCD(settings.data.Rotation, settings.data.Brightness); err != nil {
				log.Printf("startup splash unavailable: %v", err)
			}
		}
	} else if skipSelectorOnce {
		iface = settings.data.Interface
		if _, ok := findCaptureInterface(ifaces, iface); !ok {
			iface = ifaces[startupDefaultInterfaceIndex(ifaces, "")].Name
		}
		log.Printf("interface selector skipped for this service restart; using %s", iface)
		if *lcdFlag && settings.data.SplashEnabled {
			if err := showStartupSplashOnLCD(settings.data.Rotation, settings.data.Brightness); err != nil {
				log.Printf("startup splash unavailable: %v", err)
			}
		}
	} else {
		iface, startupLCD, err = chooseInterfaceAtStartup(ifaces, settings.data.Interface, *lcdFlag, settings.data.Rotation, settings.data.SplashEnabled, settings.data.Brightness)
		if err != nil {
			log.Fatalf("interface selection: %v", err)
		}
	}
	selected, ok := findCaptureInterface(ifaces, iface)
	if !ok {
		log.Fatalf("capture interface %q was not found; available: %s", iface, interfaceNames(ifaces))
	}
	activeCaptureInterface = iface
	if err := settings.save(settingsFromFlags(settings.snapshot(), channels, int(dwellFlagValue(*dwellFlag)), filterCfg, iface, selected.Kind)); err != nil {
		log.Printf("saving settings: %v", err)
	}

	if selected.Kind == interfaceKindWiFi {
		fmt.Printf("setting %s to monitor mode...\n", iface)
		if err := setMonitorMode(iface); err != nil {
			log.Fatalf("monitor mode setup for %s: %v", iface, err)
		}
	} else {
		fmt.Printf("preparing Ethernet capture on %s...\n", iface)
	}

	if err := storage.EnsureStorageDirs(); err != nil {
		log.Fatalf("storage setup: %v", err)
	}

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		log.Fatalf("interface %s: %v", iface, err)
	}
	if selected.Kind == interfaceKindEthernet && ifi.Flags&net.FlagUp == 0 {
		log.Printf("Ethernet interface %s is DOWN; bring it UP before starting capture", iface)
	}

	initialCaptureOutput = *outFlag
	fmt.Println("capture is idle; use Start Capture on the LCD or KEY1 to begin recording")

	globalIndexDB, err = storage.OpenIndexDB(*dbFlag)
	if err != nil {
		log.Fatalf("sqlite index: %v", err)
	}
	fmt.Printf("sqlite index at %s\n", *dbFlag)

	// Flush and close the pcap file on Ctrl+C / SIGTERM instead of
	// relying on defer, which does not run on the default signal
	// handling path. The vendor index is flushed after Close so the
	// by-vendor/ entries pick up the file's final size.
	sigCh := make(chan os.Signal, 1)
	maintenanceStop := make(chan struct{})
	maintenanceDone := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(maintenanceStop)
		<-maintenanceDone
		showLCDMessage("Saving...")
		captureRunning.Store(false)
		path, n, closeErr := closeCaptureFile()
		log.Printf("shutting down, saved %d packets to %s", n, path)
		if closeErr != nil {
			log.Printf("error closing pcap file: %v", closeErr)
		}
		if err := globalIndexDB.Close(); err != nil {
			log.Printf("error closing sqlite index: %v", err)
		}
		if powerOffAfterExit.Load() {
			showLCDMessage("Capture saved", fmt.Sprintf("%d packets", n), "", "Powering off")
			if out, err := exec.Command("systemctl", "poweroff").CombinedOutput(); err != nil {
				log.Printf("poweroff: %v (%s)", err, out)
			}
		} else {
			showLCDMessage("Capture saved", fmt.Sprintf("%d packets", n))
		}
		os.Exit(0)
	}()

	ctl := newController(iface, channels, *dwellFlag, filterCfg)
	ctl.SetGPSGeotaggingEnabled(settings.data.GPSGeotaggingEnabled)
	setCaptureGPSMonitor(ctl.gps)
	ctl.SetGPSEnabled(settings.data.GPSEnabled)
	ctl.SetInterfaceKind(selected.Kind)
	ctl.SetRotation(settings.data.Rotation)
	ctl.SetBrightness(settings.data.Brightness)
	ctl.SetSplashEnabled(settings.data.SplashEnabled)
	ctl.SetLiveMonitor(!settings.data.LiveMonitorDisabled)
	ctl.SetMonochrome(settings.data.Monochrome)
	ctl.SetInvertColors(settings.data.InvertColors)
	if settings.data.Theme != "" {
		ctl.SetTheme(settings.data.Theme)
	}
	ctl.SetInterfaces(ifaces)
	ctl.SetOnChange(func() {
		if err := settings.save(ctl.Settings()); err != nil {
			log.Printf("saving settings: %v", err)
		}
	})
	ctl.SetOnInterfaceRestart(func() error {
		return requestApplicationRestart(settings, true)
	})
	ctl.SetOnServiceRestart(func() error {
		return requestApplicationRestart(settings, false)
	})
	if selected.Kind == interfaceKindWiFi {
		go ctl.hopLoop()
	}
	go func() {
		defer close(maintenanceDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-maintenanceStop:
				return
			case <-ticker.C:
				if err := flushCapture(); err != nil {
					log.Printf("periodic pcap flush: %v", err)
				}
				flushNetworkIntelligence()
			}
		}
	}()

	// Protocol 0 at creation: the socket receives nothing until bind()
	// below, so the BPF filter is already in place when the first
	// frame arrives (with ETH_P_ALL here, frames from every interface
	// would queue unfiltered between socket() and the attach).
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		log.Fatalf("socket: %v", err)
	}
	defer unix.Close(fd)

	isRT, rtErr := ifaceIsRadiotap(iface)
	filterOK := selected.Kind == interfaceKindWiFi && rtErr == nil && isRT
	if selected.Kind == interfaceKindEthernet {
		log.Printf("802.11 socket BPF filters are Wi-Fi-only; Ethernet capture is unfiltered")
	} else if !filterOK {
		log.Printf("BPF filter unavailable: %s is not a radiotap monitor interface (%v)", iface, rtErr)
	} else if filterCfg.isNoop() {
		fmt.Println("BPF filter: off")
	} else if err := attachFilter(fd, filterCfg); err != nil {
		log.Fatalf("BPF filter: %v", err)
	} else {
		fmt.Printf("BPF filter: %s\n", filterCfg)
	}
	ctl.attachSocket(fd, filterOK)

	sll := &unix.SockaddrLinklayer{
		Protocol: htons(ethPAll),
		Ifindex:  ifi.Index,
	}
	if err := unix.Bind(fd, sll); err != nil {
		log.Fatalf("bind to %s: %v", iface, err)
	}
	if selected.Kind == interfaceKindEthernet {
		if err := enablePacketPromiscuous(fd, ifi.Index); err != nil {
			log.Printf("could not enable socket-level promiscuous mode on %s: %v", iface, err)
		}
	}

	if selected.Kind == interfaceKindWiFi {
		fmt.Printf("listening on %s, hopping channels %v every %s...\n", iface, channels, *dwellFlag)
	} else {
		fmt.Printf("listening on Ethernet interface %s (promiscuous socket membership requested)...\n", iface)
	}

	if *lcdFlag {
		if err := startLCD(ctl, startupLCD); err != nil {
			log.Printf("LCD UI disabled: %v", err)
		} else {
			fmt.Println("LCD UI running (pass -lcd=0 to disable)")
		}
	}
	captureStorageTicker(ctl, maintenanceStop)

	if *ringFlag {
		ring, err := setupRing(fd)
		if err != nil {
			log.Fatalf("TPACKET_V3 ring setup: %v (pass -ring=0 to fall back to per-packet recvfrom)", err)
		}
		defer ring.Close()
		packetSocketStatsTicker(fd, true, maintenanceStop)
		fmt.Println("packet ring ready (capture starts only after user confirmation)")
		for {
			frame, err := ring.NextFrame()
			if err != nil {
				log.Printf("ring read: %v", err)
				continue
			}
			noteFrameReceived()
			if selected.Kind == interfaceKindEthernet {
				handleEthernetFrame(frame)
			} else {
				handleFrame(frame)
			}
		}
	}

	packetSocketStatsTicker(fd, false, maintenanceStop)
	fmt.Println("packet receiver ready (capture starts only after user confirmation)")
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			log.Printf("recvfrom: %v", err)
			continue
		}
		noteFrameReceived()
		if selected.Kind == interfaceKindEthernet {
			handleEthernetFrame(buf[:n])
		} else {
			handleFrame(buf[:n])
		}
	}
}

func dropListFromConfig(cfg FilterConfig) string {
	var drops []string
	if cfg.DropAck {
		drops = append(drops, "ack")
	}
	if cfg.DropRTS {
		drops = append(drops, "rts")
	}
	if cfg.DropCTS {
		drops = append(drops, "cts")
	}
	if cfg.DropBlockAck {
		drops = append(drops, "blockack")
	}
	if cfg.DropNullData {
		drops = append(drops, "null")
	}
	if len(drops) == 0 {
		return "none"
	}
	return strings.Join(drops, ",")
}

func formatChannelList(channels []int) string {
	parts := make([]string, len(channels))
	for i, channel := range channels {
		parts[i] = strconv.Itoa(channel)
	}
	return strings.Join(parts, ",")
}

func dwellFlagValue(d time.Duration) int { return int(d.Milliseconds()) }

func containsInterface(ifaces []wifiInterface, name string) bool {
	_, ok := findCaptureInterface(ifaces, name)
	return ok
}

func findCaptureInterface(ifaces []wifiInterface, name string) (wifiInterface, bool) {
	for _, iface := range ifaces {
		if iface.Name == name {
			if iface.Kind == "" {
				iface.Kind = interfaceKindWiFi // compatibility for old saved/test records
			}
			return iface, true
		}
	}
	return wifiInterface{}, false
}

func interfaceNames(ifaces []wifiInterface) string {
	if len(ifaces) == 0 {
		return "none"
	}
	parts := make([]string, len(ifaces))
	for i, iface := range ifaces {
		parts[i] = iface.Name
	}
	return strings.Join(parts, ", ")
}

// parseChannels turns "1,6,11" into []int{1,6,11}.
func parseChannels(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("bad channel %q: %w", p, err)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty channel list")
	}
	return out, nil
}

// handleFrame records the raw frame to the pcapng file, parses the
// radiotap header to pull out RSSI, then dispatches the 802.11 part
// by frame type: management frames (beacon/probe-response) go to
// parse80211 for the live summary on stdout, data frames go to
// parseDataFrame (eapol.go) for the passive handshake-observation
// path. Every captured frame is written to disk regardless of type —
// the live print and handshake tracking are both views on top of
// that, not a filter on what gets recorded. (What reaches this
// function is already narrowed by the kernel BPF filter, see
// bpf_filter.go; -drop=none -minlen=0 restores record-everything.)
func handleFrame(frame []byte) {
	frameMu.Lock()
	if !captureRunning.Load() || pcapWriter == nil {
		frameMu.Unlock()
		observeLiveWiFi(frame) // memory-only; never recorded or persisted
		return
	}
	defer frameMu.Unlock()
	recorded := false
	if err := writeCapturePacketLocked(frame); err != nil {
		if errors.Is(err, errCaptureStorageLow) {
			captureRunning.Store(false)
		} else {
			noteCaptureWriteError()
		}
		log.Printf("pcap write: %v", err)
	} else {
		recorded = true
	}

	if len(frame) < 8 {
		return
	}
	if frame[0] != 0 {
		return // unexpected radiotap version
	}
	rtLen := int(binary.LittleEndian.Uint16(frame[2:4]))
	if rtLen > len(frame) {
		return
	}

	rssi, hasRSSI := extractRSSI(frame[:rtLen])
	freq, _ := extractRadiotapFrequency(frame[:rtLen])
	if recorded {
		channel := channelFromFrequency(freq)
		if channel == 0 {
			channel = int(atomic.LoadInt32(&currentChannel))
		}
		info := observeCapturedFrame(frame, rtLen, rssi, hasRSSI, channel)
		observeNetworkPacket(info, activeCaptureInterface, capturePath)
	}
	d := frame[rtLen:]
	if len(d) < 2 {
		return
	}
	observeWiFiSecurityFrame(d, time.Now())
	observeWiFiInventory(d, rssi, freq)
	fc := binary.LittleEndian.Uint16(d[0:2])
	frameType := (fc >> 2) & 0x3
	switch frameType {
	case frameTypeMgmt:
		parse80211(d, rssi, freq, recorded)
	case frameTypeData:
		parseDataFrame(d, rssi)
	}
}

// enablePacketPromiscuous requests PACKET_MR_PROMISC for this socket only.
// Linux automatically drops this membership when the socket closes, so it
// does not leave the interface's persistent flags modified.
func enablePacketPromiscuous(fd, ifindex int) error {
	mreq := unix.PacketMreq{Ifindex: int32(ifindex), Type: 1} // PACKET_MR_PROMISC
	return unix.SetsockoptPacketMreq(fd, 263, 1, &mreq)       // SOL_PACKET, PACKET_ADD_MEMBERSHIP
}

// handleEthernetFrame records the complete Ethernet frame, then performs
// best-effort L2/L3/L4 decoding for the LCD. Raw capture is never filtered by
// the decoder; protocol filters affect only the analyzer view.
func handleEthernetFrame(frame []byte) {
	frameMu.Lock()
	if !captureRunning.Load() || pcapWriter == nil {
		frameMu.Unlock()
		observeLiveEthernet(frame) // memory-only; never recorded or persisted
		return
	}
	defer frameMu.Unlock()
	if err := writeCapturePacketLocked(frame); err != nil {
		if errors.Is(err, errCaptureStorageLow) {
			captureRunning.Store(false)
		} else {
			noteCaptureWriteError()
		}
		log.Printf("pcap write: %v", err)
		return
	}
	info := observeCapturedEthernetFrame(frame)
	observeNetworkPacket(info, activeCaptureInterface, capturePath)
}

// radiotapField describes one present-bitmap field we need to walk
// over, in increasing bit-number order, to reach DBM Antenna Signal
// (bit 5). size/align are in bytes, per the radiotap.org spec:
// https://www.radiotap.org/ ("Alignment" column of each field).
// Crucially, align is each field's OWN natural alignment, not capped
// at 4 — TSFT (8 bytes) aligns to 8, and Channel, despite being 4
// bytes total, is two separate u16s and aligns to 2.
type radiotapField struct {
	bit, size, align int
}

var fieldsBeforeAntennaSignal = []radiotapField{
	{0, 8, 8}, // TSFT
	{1, 1, 1}, // Flags
	{2, 1, 1}, // Rate
	{3, 4, 2}, // Channel (freq u16 + flags u16, align 2)
	{4, 2, 1}, // FHSS
}

// extractRSSI walks the radiotap present-bitmap (handling extended
// presence words only to find where the real field data starts) and
// then walks fieldsBeforeAntennaSignal in order to compute the
// correctly aligned offset of DBM Antenna Signal (bit 5), relative
// to the absolute start of the radiotap header.
func extractRSSI(rt []byte) (int8, bool) {
	if len(rt) < 8 {
		return 0, false
	}
	present := binary.LittleEndian.Uint32(rt[4:8])
	firstPresent := present // bits 0-31 field presence; extension words only add MORE fields after, they don't redefine these bits

	pos := 8
	for present&(1<<31) != 0 {
		if pos+4 > len(rt) {
			return 0, false
		}
		present = binary.LittleEndian.Uint32(rt[pos : pos+4])
		pos += 4
	}

	if firstPresent&(1<<5) == 0 { // DBM Antenna Signal not present
		return 0, false
	}

	for _, f := range fieldsBeforeAntennaSignal {
		if firstPresent&(1<<uint(f.bit)) == 0 {
			continue
		}
		if f.align > 1 && pos%f.align != 0 {
			pos += f.align - pos%f.align
		}
		pos += f.size
	}
	// DBM Antenna Signal itself: size 1, align 1, signed.
	if pos >= len(rt) {
		return 0, false
	}
	return int8(rt[pos]), true
}

const (
	frameTypeMgmt    = 0x00
	frameTypeData    = 0x02
	subtypeBeacon    = 0x08
	subtypeProbeResp = 0x05
)

func parse80211(d []byte, rssi int8, freqMHz int, recorded bool) {
	if len(d) < 24 {
		return
	}
	fc := binary.LittleEndian.Uint16(d[0:2])
	frameType := (fc >> 2) & 0x3
	subtype := (fc >> 4) & 0xF

	if frameType != frameTypeMgmt || (subtype != subtypeBeacon && subtype != subtypeProbeResp) {
		return
	}

	bssid := d[16:22] // addr3 is the BSSID for beacon/probe-response frames
	if len(d) < 36 {
		return
	}
	// Fixed params for beacon/probe-resp: timestamp(8)+interval(2)+caps(2) = 12 bytes
	tagged := d[24+12:]
	ssid := parseSSID(tagged)
	ch := int32(channelFromFrequency(freqMHz))
	if ch == 0 {
		ch = atomic.LoadInt32(&currentChannel)
	}

	var bssidArr [6]byte
	copy(bssidArr[:], bssid)
	vendor, haveVendor := storage.LookupVendor(bssidArr)
	var gpsObservation *storage.GPSObservation
	// Geotags belong to packets actually written to a capture. The live
	// inventory can still update while idle or paused without GPS history.
	if recorded {
		gpsObservation = captureGPSObservation()
	}
	if haveVendor {
		vendorIndex.NoteVendorSightingGPS(vendor, gpsObservation)
	} else {
		vendor = "-"
	}
	observeNetwork(bssidArr, ssid, vendor, ch, rssi)
	globalIndexDB.RecordNetworkSighting(bssidArr, ssid, vendor, ch, rssi, capturePath, gpsObservation)

	if *verboseFlag {
		fmt.Printf("ch=%-3d BSSID=%02x:%02x:%02x:%02x:%02x:%02x vendor=%-24q SSID=%-20q RSSI=%d subtype=%#x\n",
			ch, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], vendor, ssid, rssi, subtype)
	}
}

// parseSSID looks for tag 0 (SSID) among the tagged parameters.
func parseSSID(tagged []byte) string {
	i := 0
	for i+2 <= len(tagged) {
		tag := tagged[i]
		tagLen := int(tagged[i+1])
		i += 2
		if i+tagLen > len(tagged) {
			break
		}
		if tag == 0 {
			if tagLen == 0 {
				return "<hidden>"
			}
			return string(tagged[i : i+tagLen])
		}
		i += tagLen
	}
	return "<no-ssid-tag>"
}
