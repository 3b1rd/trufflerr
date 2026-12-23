package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"trufflerr/internal/plugin"
	"trufflerr/internal/storage"
)

const webUIPort = 8080

//go:embed webui/index.html
var webUIFiles embed.FS

type webUIInterface struct {
	Name string `json:"name"`
	IPv4 string `json:"ipv4"`
}

func discoverWebUIInterfaces() ([]webUIInterface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}

	var out []webUIInterface
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			ip = ip.To4()
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, webUIInterface{Name: iface.Name, IPv4: ip.String()})
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].IPv4 < out[j].IPv4
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func defaultRouteInterface(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	bestMetric := ^uint64(0)
	best := ""
	for index, line := range strings.Split(string(data), "\n") {
		if index == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&1 == 0 {
			continue
		}
		metric, err := strconv.ParseUint(fields[6], 10, 32)
		if err != nil {
			metric = ^uint64(0) - 1
		}
		if metric < bestMetric {
			bestMetric = metric
			best = fields[0]
		}
	}
	return best
}

func selectWebUIInterface(interfaces []webUIInterface, routeInterface string) (webUIInterface, bool) {
	if routeInterface != "" {
		for _, iface := range interfaces {
			if iface.Name == routeInterface {
				return iface, true
			}
		}
	}
	if len(interfaces) == 0 {
		return webUIInterface{}, false
	}
	return interfaces[0], true
}

type webUIServer struct {
	mu      sync.Mutex
	plugins *plugin.Manager
	server  *http.Server
	iface   string
	pin     string
	address string
}

func newWebUIServer() *webUIServer { return &webUIServer{} }

func (w *webUIServer) StartAuto(ctl *Controller) error {
	interfaces, err := discoverWebUIInterfaces()
	if err != nil {
		return err
	}
	iface, ok := selectWebUIInterface(interfaces, defaultRouteInterface("/proc/net/route"))
	if !ok {
		return errors.New("no active network interface with a usable IPv4 address")
	}
	return w.Start(iface.Name, iface.IPv4, ctl)
}

func (w *webUIServer) Start(iface, ip string, ctl *Controller) error {
	if err := w.Stop(); err != nil {
		return fmt.Errorf("stop previous WebUI: %w", err)
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil || parsedIP.To4() == nil {
		return fmt.Errorf("%q is not a valid IPv4 address", ip)
	}
	pin, err := generateWebUIPIN()
	if err != nil {
		return fmt.Errorf("generate WebUI access PIN: %w", err)
	}
	sessionToken, err := generateWebUISessionToken()
	if err != nil {
		return fmt.Errorf("generate WebUI session: %w", err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(parsedIP.String(), strconv.Itoa(webUIPort)))
	if err != nil {
		return fmt.Errorf("listen on %s:%d: %w", ip, webUIPort, err)
	}

	srv := &http.Server{
		Handler:           newWebUIHandler(ctl, pin, sessionToken, w.plugins),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	w.mu.Lock()
	w.server = srv
	w.iface = iface
	w.pin = pin
	w.address = "http://" + net.JoinHostPort(parsedIP.String(), strconv.Itoa(webUIPort))
	w.mu.Unlock()

	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("WebUI server: %v", err)
		}
		w.mu.Lock()
		if w.server == srv {
			w.server = nil
			w.iface = ""
			w.pin = ""
			w.address = ""
		}
		w.mu.Unlock()
	}()
	return nil
}

func (w *webUIServer) Stop() error {
	w.mu.Lock()
	srv := w.server
	w.server = nil
	w.iface = ""
	w.pin = ""
	w.address = ""
	w.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
		return err
	}
	return nil
}

func (w *webUIServer) Snapshot() (running bool, iface, address, pin string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.server != nil, w.iface, w.address, w.pin
}

func generateWebUIPIN() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", value.Int64()), nil
}

func normalizeWebUIPIN(value string) string {
	var normalized strings.Builder
	for _, character := range value {
		switch {
		case character >= '0' && character <= '9':
			normalized.WriteRune(character)
		case unicode.IsSpace(character), unicode.Is(unicode.Pd, character), character == '\u2212':
			continue
		default:
			return ""
		}
	}
	return normalized.String()
}

func generateWebUISessionToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

type webUICaptureStatus struct {
	DeviceTime           time.Time       `json:"deviceTime"`
	Version              string          `json:"version"`
	State                string          `json:"state"`
	Running              bool            `json:"running"`
	FileOpen             bool            `json:"fileOpen"`
	Packets              uint64          `json:"packets"`
	DeauthFrames         uint64          `json:"deauthFrames"`
	DisassocFrames       uint64          `json:"disassocFrames"`
	AuthFailFrames       uint64          `json:"authFailFrames"`
	ProbeReqBursts       uint64          `json:"probeReqBursts"`
	DeauthBurstDetected  bool            `json:"deauthBurstDetected"`
	Interface            string          `json:"interface"`
	InterfaceKind        string          `json:"interfaceKind"`
	Channel              int             `json:"channel"`
	ChannelPreset        string          `json:"channelPreset"`
	DwellMS              int             `json:"dwellMs"`
	File                 string          `json:"file"`
	Theme                string          `json:"theme"`
	Accent               string          `json:"accent"`
	AccentMuted          string          `json:"accentMuted"`
	Panel                string          `json:"panel"`
	PanelAlt             string          `json:"panelAlt"`
	Monochrome           bool            `json:"monochrome"`
	InvertColors         bool            `json:"invertColors"`
	Brightness           int             `json:"brightness"`
	Rotation             int             `json:"rotation"`
	SplashEnabled        bool            `json:"splashEnabled"`
	LiveMonitor          bool            `json:"liveMonitor"`
	GPSGeotaggingEnabled bool            `json:"gpsGeotaggingEnabled"`
	GPSEnabled           bool            `json:"gpsEnabled"`
	FilterAvailable      bool            `json:"filterAvailable"`
	Filter               FilterConfig    `json:"filter"`
	InterfaceChanged     bool            `json:"interfaceChanged"`
	SourceInterface      string          `json:"sourceInterface"`
	StorageLow           bool            `json:"storageLow"`
	WriteFailed          bool            `json:"writeFailed"`
	ChannelOptions       []string        `json:"channelOptions"`
	InterfaceOptions     []wifiInterface `json:"interfaceOptions"`
}

func rgb565Hex(value uint16) string {
	r := uint8((value >> 11) & 0x1f)
	g := uint8((value >> 5) & 0x3f)
	b := uint8(value & 0x1f)
	r = uint8((uint16(r)*255 + 15) / 31)
	g = uint8((uint16(g)*255 + 31) / 63)
	b = uint8((uint16(b)*255 + 15) / 31)
	return fmt.Sprintf("#%02x%02x%02x", r, g, b)
}

func currentWebUITheme(ctl *Controller) (accent, muted, panel, panelAlt string) {
	palette, ok := palettes[ctl.Theme()]
	if !ok {
		palette = palettes["Teal"]
	}
	accentColor, mutedColor := palette.accent, palette.muted
	panelColor, panelAltColor := palette.selected, palette.header
	if ctl.Monochrome() {
		accentColor = rgb565(255, 255, 255)
		mutedColor = rgb565(206, 206, 206)
		panelColor = rgb565(16, 16, 16)
		panelAltColor = rgb565(8, 8, 8)
	}
	if ctl.InvertColors() {
		accentColor = ^accentColor
		mutedColor = ^mutedColor
		panelColor = ^panelColor
		panelAltColor = ^panelAltColor
	}
	return rgb565Hex(accentColor), rgb565Hex(mutedColor), rgb565Hex(panelColor), rgb565Hex(panelAltColor)
}

func currentWebUICaptureStatus(ctl *Controller) webUICaptureStatus {
	settings := ctl.Settings()
	security := liveWiFiSecurity.snapshot(time.Now())
	accent, muted, panel, panelAlt := currentWebUITheme(ctl)
	status := webUICaptureStatus{
		DeviceTime: time.Now(),
		Version:    releaseVersion, Running: ctl.Running(), FileOpen: ctl.CaptureFileOpen(),
		Packets: ctl.Packets(), DeauthFrames: security.DeauthTotal,
		DisassocFrames: security.DisassocTotal, AuthFailFrames: security.AuthFailTotal,
		ProbeReqBursts: security.ProbeReqBursts, DeauthBurstDetected: security.DeauthBurstDetected,
		Interface:     ctl.SelectedInterfaceLabel(),
		InterfaceKind: ctl.InterfaceKind(), Channel: ctl.Channel(), ChannelPreset: ctl.ChannelLabel(),
		DwellMS: int(ctl.Dwell().Milliseconds()), File: ctl.CaptureFileName(),
		Theme: ctl.Theme(), Accent: accent, AccentMuted: muted, Panel: panel, PanelAlt: panelAlt,
		Monochrome: ctl.Monochrome(), InvertColors: ctl.InvertColors(), Brightness: ctl.Brightness(),
		Rotation: ctl.Rotation(), SplashEnabled: ctl.SplashEnabled(), LiveMonitor: ctl.LiveMonitor(),
		GPSGeotaggingEnabled: ctl.GPSGeotaggingEnabled(),
		GPSEnabled:           ctl.GPSEnabled(),
		FilterAvailable:      ctl.FilterAvailable(), Filter: ctl.Filter(), InterfaceChanged: ctl.InterfaceChanged(),
		SourceInterface: settings.Interface, StorageLow: captureStorageLow.Load(), WriteFailed: captureWriteFailed.Load(),
		ChannelOptions: ctl.ChannelPresets(), InterfaceOptions: ctl.InterfaceOptions(),
	}
	switch {
	case !status.FileOpen:
		status.State = "IDLE"
		if currentCapturePath() != "" {
			status.State = "SAVED"
		}
	case captureWriteFailed.Load():
		status.State = "ERROR"
	case captureStorageLow.Load():
		status.State = "LOW DISK"
	case status.Running:
		status.State = "RECORDING"
	default:
		status.State = "PAUSED"
	}
	return status
}

type webUILoginRequest struct {
	PIN string `json:"pin"`
}

type webUIResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

type webUISettingsRequest struct {
	Theme                string `json:"theme"`
	Brightness           *int   `json:"brightness"`
	Monochrome           *bool  `json:"monochrome"`
	InvertColors         *bool  `json:"invertColors"`
	Rotation             *int   `json:"rotation"`
	SplashEnabled        *bool  `json:"splashEnabled"`
	LiveMonitor          *bool  `json:"liveMonitor"`
	GPSGeotaggingEnabled *bool  `json:"gpsGeotaggingEnabled"`
	GPSEnabled           *bool  `json:"gpsEnabled"`
}

type webUIFilterRequest struct {
	Filter FilterConfig `json:"filter"`
}

type webUILabelRequest struct {
	Label string `json:"label"`
}

type webUIInterfaceRequest struct {
	Name string `json:"name"`
}

type webUIFileInfo struct {
	Name            string    `json:"name"`
	Size            int64     `json:"size"`
	Modified        time.Time `json:"modified"`
	HasGPS          bool      `json:"hasGps,omitempty"`
	Latitude        *float64  `json:"latitude,omitempty"`
	Longitude       *float64  `json:"longitude,omitempty"`
	HDOP            *float64  `json:"hdop,omitempty"`
	GPSSatellites   int       `json:"gpsSatellites,omitempty"`
	GPSObservations int       `json:"gpsObservations,omitempty"`
	LastGPSFix      time.Time `json:"lastGpsFix,omitempty"`
}

type webUIVendorInfo struct {
	Name     string          `json:"name"`
	Captures []webUIFileInfo `json:"captures"`
}

type webUIStorageStatus struct {
	Available bool   `json:"available"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	FreeBytes uint64 `json:"freeBytes"`
}

type webUIPluginRunRequest struct {
	PluginID string          `json:"pluginId"`
	ActionID string          `json:"actionId"`
	Input    json.RawMessage `json:"input,omitempty"`
}

type webUIFileAnalysis struct {
	Name     string         `json:"name"`
	State    string         `json:"state"`
	Progress int            `json:"progress"`
	Report   *CaptureReport `json:"report,omitempty"`
	Error    string         `json:"error,omitempty"`
}

type webUIAnalyzerData struct {
	Report          TrafficReport     `json:"report"`
	AccessPoints    []APRecord        `json:"accessPoints"`
	APSecurity      []NamedStat       `json:"apSecurity"`
	APChannelLoad   []ChannelStat     `json:"apChannelLoad"`
	Packets         []PacketInfo      `json:"packets"`
	PacketCounts    map[string]uint64 `json:"packetCounts"`
	ProtocolFilters []string          `json:"protocolFilters"`
}

type webUISecurityData struct {
	DeauthFrames        uint64     `json:"deauthFrames"`
	DisassocFrames      uint64     `json:"disassocFrames"`
	AuthFailFrames      uint64     `json:"authFailFrames"`
	ProbeReqFrames      uint64     `json:"probeReqFrames"`
	ProbeReqBursts      uint64     `json:"probeReqBursts"`
	DeauthLastMinute    int        `json:"deauthLastMinute"`
	DisassocLastMinute  int        `json:"disassocLastMinute"`
	AuthFailLastMinute  int        `json:"authFailLastMinute"`
	ProbeReqLastMinute  int        `json:"probeReqLastMinute"`
	BurstDetected       bool       `json:"burstDetected"`
	DeauthBurstBSSIDs   []string   `json:"deauthBurstBssids"`
	SuspiciousAPs       []APRecord `json:"suspiciousAPs"`
	RogueAPs            []APRecord `json:"rogueAPs"`
	OpenAPs             []APRecord `json:"openAPs"`
	WeakCryptoAPs       []APRecord `json:"weakCryptoAPs"`
	PMFNotAdvertisedAPs []APRecord `json:"pmfNotAdvertisedAPs"`
	ObservedAPs         int        `json:"observedAps"`
	RecentEvents        []string   `json:"recentEvents"`
}

type webUINetworkData struct {
	Devices       []storage.DeviceRecord          `json:"devices"`
	DHCP          []storage.DHCPLeaseRecord       `json:"dhcp"`
	DNS           []storage.DNSRecord             `json:"dns"`
	ARP           []storage.ARPRecord             `json:"arp"`
	IPv6          []storage.IPv6ObservationRecord `json:"ipv6"`
	Conversations []storage.ConversationRecord    `json:"conversations"`
}

func newWebUIHandler(ctl *Controller, pin, sessionToken string, pluginManagers ...*plugin.Manager) http.Handler {
	mux := http.NewServeMux()
	var plugins *plugin.Manager
	if len(pluginManagers) > 0 {
		plugins = pluginManagers[0]
	}
	index, err := webUIFiles.ReadFile("webui/index.html")
	if err != nil {
		panic(err)
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		accent, muted, panel, panelAlt := currentWebUITheme(ctl)
		themeName := ctl.Theme()
		if !validTheme(themeName) {
			themeName = "Teal"
		}
		page := strings.Replace(string(index), `<html lang="en">`, fmt.Sprintf(`<html lang="en" data-theme="%s" data-monochrome="%t" data-inverted="%t">`, themeName, ctl.Monochrome(), ctl.InvertColors()), 1)
		page = strings.Replace(page, `<meta name="theme-color" content="#071614">`, fmt.Sprintf(`<meta name="theme-color" content="%s">`, panelAlt), 1)
		themeStyle := fmt.Sprintf(`<style id="device-theme">:root[data-theme][data-monochrome][data-inverted]{--accent:%s;--accent-muted:%s;--panel:%s;--panel-alt:%s}</style>`, accent, muted, panel, panelAlt)
		page = strings.Replace(page, "</head>", themeStyle+"</head>", 1)
		_, _ = w.Write([]byte(page))
	})

	var attemptsMu sync.Mutex
	attempts := make(map[string]loginAttempt)
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		remote := remoteHost(r.RemoteAddr)
		attemptsMu.Lock()
		attempt := attempts[remote]
		if time.Now().Before(attempt.ResetAt) && attempt.Count >= 10 {
			attemptsMu.Unlock()
			writeWebUIError(w, http.StatusTooManyRequests, "Too many attempts from this device. Switch WebUI OFF and ON to generate a fresh PIN and reset the login limit.")
			return
		}
		attemptsMu.Unlock()

		var request webUILoginRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			log.Printf("WebUI login rejected from %s: invalid JSON request (%v)", remote, err)
			writeWebUIError(w, http.StatusBadRequest, "Invalid login request. Reload the page and try again.")
			return
		}
		candidate := normalizeWebUIPIN(request.PIN)
		if len(candidate) != 8 {
			log.Printf("WebUI login rejected from %s: invalid PIN format (digits=%d)", remote, len(candidate))
			writeWebUIError(w, http.StatusBadRequest, fmt.Sprintf("PIN format: expected 8 digits, received %d after removing spaces and dashes.", len(candidate)))
			return
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(pin)) != 1 {
			attemptsMu.Lock()
			attempt = attempts[remote]
			if time.Now().After(attempt.ResetAt) {
				attempt = loginAttempt{ResetAt: time.Now().Add(5 * time.Minute)}
			}
			attempt.Count++
			attempts[remote] = attempt
			attemptsMu.Unlock()
			log.Printf("WebUI login rejected from %s: PIN mismatch (digits=8)", remote)
			writeWebUIError(w, http.StatusUnauthorized, "PIN did not match. Read the current 8-digit Access PIN on the LCD. It changes each time WebUI is switched OFF and ON.")
			return
		}
		log.Printf("WebUI login accepted from %s", remote)
		attemptsMu.Lock()
		delete(attempts, remote)
		attemptsMu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name: "trufflerr_webui", Value: sessionToken, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400,
		})
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true})
	})

	authorized := func(w http.ResponseWriter, r *http.Request) bool {
		cookie, err := r.Cookie("trufflerr_webui")
		if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(sessionToken)) != 1 {
			writeWebUIError(w, http.StatusUnauthorized, "Authentication required.")
			return false
		}
		return true
	}
	get := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return false
		}
		return authorized(w, r)
	}
	post := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return false
		}
		if !authorized(w, r) {
			return false
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			parsed, err := neturl.Parse(origin)
			if err != nil || !strings.EqualFold(parsed.Host, r.Host) {
				writeWebUIError(w, http.StatusForbidden, "Cross-origin request rejected.")
				return false
			}
		}
		return true
	}

	mux.HandleFunc("/api/plugins", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		var available []plugin.Info
		if plugins != nil {
			available = plugins.List()
		}
		if available == nil {
			available = []plugin.Info{}
		}
		writeWebUIJSON(w, http.StatusOK, map[string]any{"plugins": available})
	})

	mux.HandleFunc("/api/plugins/reload", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if plugins == nil {
			writeWebUIError(w, http.StatusServiceUnavailable, "Plugin system is unavailable.")
			return
		}
		if err := plugins.Reload(); err != nil {
			writeWebUIError(w, http.StatusInternalServerError, "Could not scan the plugin directory.")
			return
		}
		writeWebUIJSON(w, http.StatusOK, map[string]any{"plugins": plugins.List()})
	})

	mux.HandleFunc("/api/plugins/run", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if plugins == nil {
			writeWebUIError(w, http.StatusServiceUnavailable, "Plugin system is unavailable.")
			return
		}
		var request webUIPluginRunRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid plugin request.")
			return
		}
		if request.PluginID == "" || request.ActionID == "" {
			writeWebUIError(w, http.StatusBadRequest, "Plugin and action are required.")
			return
		}
		mode, ok := plugins.ActionInput(request.PluginID, request.ActionID)
		if !ok {
			writeWebUIError(w, http.StatusNotFound, "Plugin action was not found.")
			return
		}
		input, err := pluginInput(mode, request.Input)
		if err != nil {
			writeWebUIError(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), plugin.MaxTTL)
		defer cancel()
		response, err := plugins.Run(ctx, request.PluginID, request.ActionID, input)
		if err != nil {
			writeWebUIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, response)
	})

	mux.HandleFunc("/api/gps", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, ctl.GPSStatus())
	})

	mux.HandleFunc("/api/gps/observations", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		if globalIndexDB == nil {
			writeWebUIJSON(w, http.StatusOK, []storage.GPSObservation{})
			return
		}
		writeWebUIJSON(w, http.StatusOK, globalIndexDB.ListNetworkGPSObservations(2000))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, currentWebUICaptureStatus(ctl))
	})

	mux.HandleFunc("/api/analyzer", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		filter := strings.ToUpper(r.URL.Query().Get("filter"))
		if filter == "" {
			filter = "ALL"
		}
		if !validProtocolFilter(filter) {
			writeWebUIError(w, http.StatusBadRequest, "Unsupported protocol filter.")
			return
		}
		order := APSortSignal
		switch strings.ToLower(r.URL.Query().Get("sort")) {
		case "", "signal":
		case "name":
			order = APSortName
		case "clients":
			order = APSortClients
		default:
			writeWebUIError(w, http.StatusBadRequest, "Unsupported access-point sort order.")
			return
		}
		report, _ := liveSession.report()
		accessPoints := liveAPs.Snapshot(order)
		counts := make(map[string]uint64, len(protocolFilters))
		for _, name := range protocolFilters {
			counts[name] = packetCount(name)
		}
		writeWebUIJSON(w, http.StatusOK, webUIAnalyzerData{
			Report: report, AccessPoints: accessPoints,
			APSecurity: securityCounts(accessPoints), APChannelLoad: channelOccupancy(accessPoints),
			Packets: recentPackets(filter, 32), PacketCounts: counts,
			ProtocolFilters: append([]string(nil), protocolFilters...),
		})
	})

	mux.HandleFunc("/api/security", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		snapshot := liveWiFiSecurity.snapshot(time.Now())
		aps := liveAPs.Snapshot(APSortName)
		suspicious, rogue, open, weak, pmfNotAdvertised := classifySecurityAPs(aps)
		suspicious = includeChangedAPProfiles(suspicious, aps, liveWiFiSecurity.changedAPProfileBSSIDs())
		writeWebUIJSON(w, http.StatusOK, webUISecurityData{
			DeauthFrames: snapshot.DeauthTotal, DisassocFrames: snapshot.DisassocTotal,
			AuthFailFrames: snapshot.AuthFailTotal, ProbeReqFrames: snapshot.ProbeReqTotal,
			ProbeReqBursts:   snapshot.ProbeReqBursts,
			DeauthLastMinute: snapshot.DeauthLastMinute, DisassocLastMinute: snapshot.DisassocLastMinute,
			AuthFailLastMinute: snapshot.AuthFailLastMinute, ProbeReqLastMinute: snapshot.ProbeReqLastMinute,
			BurstDetected: snapshot.DeauthBurstDetected, DeauthBurstBSSIDs: snapshot.DeauthBurstBSSIDs,
			SuspiciousAPs: suspicious, RogueAPs: rogue, OpenAPs: open,
			WeakCryptoAPs: weak, PMFNotAdvertisedAPs: pmfNotAdvertised,
			ObservedAPs: len(aps), RecentEvents: snapshot.RecentEvents,
		})
	})

	mux.HandleFunc("/api/network", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUINetworkData{
			Devices: networkDeviceRecords(100), DHCP: networkDHCPRecords(100),
			DNS: networkDNSRecords(100), ARP: networkARPRecords(100),
			IPv6: networkIPv6Records(100), Conversations: networkConversationRecords(100),
		})
	})

	mux.HandleFunc("/api/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, captureDiagnosticsSnapshot())
	})

	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request webUISettingsRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid settings request.")
			return
		}
		if request.Theme != "" && !ctl.SetTheme(request.Theme) {
			writeWebUIError(w, http.StatusBadRequest, "Unsupported display color.")
			return
		}
		if request.Brightness != nil {
			ctl.SetBrightness(*request.Brightness)
		}
		if request.Monochrome != nil {
			ctl.SetMonochrome(*request.Monochrome)
		}
		if request.InvertColors != nil {
			ctl.SetInvertColors(*request.InvertColors)
		}
		if request.Rotation != nil {
			if *request.Rotation != 0 && *request.Rotation != 90 && *request.Rotation != 180 && *request.Rotation != 270 {
				writeWebUIError(w, http.StatusBadRequest, "Rotation must be 0, 90, 180 or 270 degrees.")
				return
			}
			ctl.SetRotation(*request.Rotation)
		}
		if request.SplashEnabled != nil {
			ctl.SetSplashEnabled(*request.SplashEnabled)
		}
		if request.LiveMonitor != nil {
			ctl.SetLiveMonitor(*request.LiveMonitor)
		}
		if request.GPSGeotaggingEnabled != nil {
			ctl.SetGPSGeotaggingEnabled(*request.GPSGeotaggingEnabled)
		}
		if request.GPSEnabled != nil {
			ctl.SetGPSEnabled(*request.GPSEnabled)
		}
		writeWebUIJSON(w, http.StatusOK, currentWebUICaptureStatus(ctl))
	})

	mux.HandleFunc("/api/settings/filter", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if !ctl.FilterAvailable() {
			writeWebUIError(w, http.StatusConflict, "Packet filters are unavailable for this capture interface.")
			return
		}
		var request webUIFilterRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid filter settings.")
			return
		}
		if request.Filter.MinDot11Len < 0 || request.Filter.MinDot11Len > minLenMax {
			writeWebUIError(w, http.StatusBadRequest, "Minimum frame length must be between 0 and 64 bytes.")
			return
		}
		ctl.UpdateFilter(func(current *FilterConfig) { *current = request.Filter })
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Capture filters updated."})
	})

	mux.HandleFunc("/api/settings/channels", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request webUILabelRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil || !ctl.SetChannelPreset(request.Label) {
			writeWebUIError(w, http.StatusBadRequest, "Unsupported channel preset.")
			return
		}
		writeWebUIJSON(w, http.StatusOK, currentWebUICaptureStatus(ctl))
	})

	mux.HandleFunc("/api/settings/dwell", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request struct {
			Milliseconds int `json:"milliseconds"`
		}
		if err := decodeWebUIJSON(w, r, &request); err != nil || request.Milliseconds < int(dwellMin.Milliseconds()) || request.Milliseconds > int(dwellMax.Milliseconds()) {
			writeWebUIError(w, http.StatusBadRequest, "Dwell must be between 100 and 2000 milliseconds.")
			return
		}
		ctl.SetDwellMS(request.Milliseconds)
		writeWebUIJSON(w, http.StatusOK, currentWebUICaptureStatus(ctl))
	})

	mux.HandleFunc("/api/settings/interface", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request webUIInterfaceRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid interface selection.")
			return
		}
		if err := ctl.SelectInterface(request.Name); err != nil {
			writeWebUIError(w, http.StatusConflict, err.Error())
			return
		}
		if err := ctl.RequestInterfaceRestart(); err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Device is restarting to apply the capture interface."})
	})

	mux.HandleFunc("/api/capture/start", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if captureStorageLow.Load() {
			writeWebUIError(w, http.StatusConflict, "Storage space is too low.")
			return
		}
		if captureWriteFailed.Load() {
			writeWebUIError(w, http.StatusConflict, "The current capture has a write error.")
			return
		}
		if ctl.CaptureFileOpen() {
			ctl.SetRunning(true)
			writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Capture resumed."})
			return
		}
		if ctl.InterfaceChanged() {
			writeWebUIError(w, http.StatusConflict, "Restart Trufflerr to apply the selected capture interface.")
			return
		}
		if _, err := ctl.StartNewFile(); err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Capture started."})
	})

	mux.HandleFunc("/api/capture/pause", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if !ctl.CaptureFileOpen() {
			writeWebUIError(w, http.StatusConflict, "There is no open capture to pause.")
			return
		}
		ctl.SetRunning(false)
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Capture paused."})
	})

	mux.HandleFunc("/api/capture/save", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if !ctl.CaptureFileOpen() {
			writeWebUIError(w, http.StatusConflict, "There is no open capture to save.")
			return
		}
		path, packets, err := ctl.SaveAndStop()
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: fmt.Sprintf("Saved %d packets to %s.", packets, filepath.Base(path))})
	})

	mux.HandleFunc("/api/session/reset", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		liveSession.reset()
		liveAPs.Reset()
		liveWiFiSecurity.reset()
		resetPacketLedger()
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Session analysis was reset."})
	})

	mux.HandleFunc("/api/files", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		files := recentCaptureFiles(0)
		out := make([]webUIFileInfo, 0, len(files))
		for _, file := range files {
			out = append(out, webUIFileInfo{Name: file.Name, Size: file.Size, Modified: file.ModTime, HasGPS: file.HasGPSSidecar})
		}
		writeWebUIJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("/api/storage", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, currentWebUIStorageStatus())
	})

	mux.HandleFunc("/api/files/vendors", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		names, err := storage.ListVendorConfigFiles()
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		vendors := make([]webUIVendorInfo, 0, len(names))
		for _, name := range names {
			entries, err := storage.ReadVendorConfig(name)
			if err != nil {
				continue
			}
			vendor := webUIVendorInfo{Name: strings.TrimSuffix(name, filepath.Ext(name)), Captures: make([]webUIFileInfo, 0, len(entries))}
			for _, entry := range entries {
				file, ok := findWebUIFile(entry.Filename)
				if !ok {
					continue
				}
				info := webUIFileInfo{Name: file.Name, Size: file.Size, Modified: file.ModTime, HasGPS: file.HasGPSSidecar}
				if entry.GPSObservations > 0 {
					lat, lon, hdop := entry.Latitude, entry.Longitude, entry.HDOP
					info.Latitude, info.Longitude, info.HDOP = &lat, &lon, &hdop
					info.GPSSatellites, info.GPSObservations, info.LastGPSFix = entry.Satellites, entry.GPSObservations, entry.LastGPSFix
				}
				vendor.Captures = append(vendor.Captures, info)
			}
			vendors = append(vendors, vendor)
		}
		writeWebUIJSON(w, http.StatusOK, vendors)
	})

	mux.HandleFunc("/api/files/download", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		file, ok := findWebUIFile(r.URL.Query().Get("name"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(file.Path)))
		http.ServeFile(w, r, file.Path)
	})

	mux.HandleFunc("/api/files/download-gps", func(w http.ResponseWriter, r *http.Request) {
		if !get(w, r) {
			return
		}
		file, ok := findWebUIFile(r.URL.Query().Get("name"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		trackPath := file.Path + ".gps.jsonl"
		info, err := os.Lstat(trackPath)
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(trackPath)))
		http.ServeFile(w, r, trackPath)
	})

	mux.HandleFunc("/api/files/analyze", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request webUILabelRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid file request.")
			return
		}
		file, ok := findWebUIFile(request.Label)
		if !ok {
			writeWebUIError(w, http.StatusNotFound, "Capture file not found.")
			return
		}
		job, err := captureAnalysis.get(file.Path)
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		state := job.state()
		result := webUIFileAnalysis{Name: file.Name, Progress: state.Percent, State: "ANALYZING"}
		if state.Finished {
			if state.Err != nil {
				result.State, result.Error = "ERROR", state.Err.Error()
			} else {
				result.State, result.Report = "READY", &state.Report
			}
		}
		writeWebUIJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/files/export-report", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		var request webUILabelRequest
		if err := decodeWebUIJSON(w, r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, "Invalid report request.")
			return
		}
		file, ok := findWebUIFile(request.Label)
		if !ok {
			writeWebUIError(w, http.StatusNotFound, "Capture file not found.")
			return
		}
		job, err := captureAnalysis.get(file.Path)
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		state := job.state()
		if !state.Finished {
			writeWebUIError(w, http.StatusConflict, fmt.Sprintf("Analysis is still running (%d%%).", state.Percent))
			return
		}
		if state.Err != nil {
			writeWebUIError(w, http.StatusConflict, state.Err.Error())
			return
		}
		path, err := exportCaptureReport(state.Report)
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Report exported to " + filepath.Base(path)})
	})

	mux.HandleFunc("/api/files/export-last", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if ctl.Running() || ctl.CaptureFileOpen() {
			writeWebUIError(w, http.StatusConflict, "Pause and save the active capture first.")
			return
		}
		path, err := exportCurrentCapture()
		if err != nil {
			writeWebUIError(w, http.StatusConflict, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Exported " + filepath.Base(path)})
	})

	mux.HandleFunc("/api/files/delete-last", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if ctl.Running() || ctl.CaptureFileOpen() {
			writeWebUIError(w, http.StatusConflict, "Pause and save the active capture first.")
			return
		}
		if err := clearCurrentCapture(); err != nil {
			writeWebUIError(w, http.StatusConflict, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Last capture deleted."})
	})

	mux.HandleFunc("/api/system/restart", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		if err := ctl.RequestServiceRestart(); err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Restart requested."})
	})

	mux.HandleFunc("/api/system/exit", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Exit requested."})
		go ctl.RequestExit(false)
	})

	mux.HandleFunc("/api/system/poweroff", func(w http.ResponseWriter, r *http.Request) {
		if !post(w, r) {
			return
		}
		writeWebUIJSON(w, http.StatusOK, webUIResponse{OK: true, Message: "Power off requested."})
		go ctl.RequestExit(true)
	})

	return mux
}

func decodeWebUIJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination)
}

func currentWebUIStorageStatus() webUIStorageStatus {
	status := webUIStorageStatus{}
	entries, err := os.ReadDir(storage.PcapDir)
	if err != nil {
		return status
	}
	status.Available = true
	active := ""
	if captureFileOpen() {
		active = filepath.Clean(currentCapturePath())
	}
	scan := func(dir string, entries []os.DirEntry) {
		for _, entry := range entries {
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".pcapng") {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			path := filepath.Clean(filepath.Join(dir, entry.Name()))
			status.Bytes += info.Size()
			if path != active {
				status.Files++
			}
		}
	}
	scan(storage.PcapDir, entries)
	if exports, err := os.ReadDir(filepath.Join(storage.PcapDir, "exports")); err == nil {
		scan(filepath.Join(storage.PcapDir, "exports"), exports)
	}
	status.FreeBytes = captureFreeBytes.Load()
	return status
}

func findWebUIFile(name string) (captureFileEntry, bool) {
	if name == "" || filepath.Base(name) != name {
		return captureFileEntry{}, false
	}
	for _, file := range recentCaptureFiles(0) {
		if file.Name == name {
			return file, true
		}
	}
	return captureFileEntry{}, false
}

type loginAttempt struct {
	Count   int
	ResetAt time.Time
}

func remoteHost(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return strings.Trim(host, "[]")
}

func writeWebUIJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeWebUIError(w http.ResponseWriter, status int, message string) {
	writeWebUIJSON(w, status, webUIResponse{OK: false, Message: message})
}
