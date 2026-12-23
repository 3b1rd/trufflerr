package app

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trufflerr/internal/plugin"
)

func TestDiscoverWebUIInterfacesReturnsIPv4Addresses(t *testing.T) {
	interfaces, err := discoverWebUIInterfaces()
	if err != nil {
		t.Fatalf("discoverWebUIInterfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Name == "" {
			t.Fatal("discovered interface with an empty name")
		}
		if !strings.Contains(iface.IPv4, ".") {
			t.Fatalf("interface %q has non-IPv4 address %q", iface.Name, iface.IPv4)
		}
	}
}

func TestGenerateWebUIPIN(t *testing.T) {
	pin, err := generateWebUIPIN()
	if err != nil {
		t.Fatalf("generateWebUIPIN: %v", err)
	}
	if len(pin) != 8 {
		t.Fatalf("PIN length = %d, want 8", len(pin))
	}
	for _, digit := range pin {
		if digit < '0' || digit > '9' {
			t.Fatalf("PIN contains non-digit %q", digit)
		}
	}
}

func TestWebUIHandlerRequiresPINAndReportsStatus(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("GET page: %v", err)
	}
	page, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatalf("read page: %v", readErr)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(page), "Trufflerr WebUI") {
		t.Fatalf("page response = %d, expected Trufflerr WebUI", response.StatusCode)
	}

	response, err = http.Get(server.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET status without PIN: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status code = %d, want %d", response.StatusCode, http.StatusUnauthorized)
	}

	loginBody := strings.NewReader(`{"pin":"1234 5678"}`)
	response, err = http.Post(server.URL+"/api/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("login status = %d: %s", response.StatusCode, body)
	}
	cookies := response.Cookies()
	response.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("login did not set a session cookie")
	}

	request, err := http.NewRequest(http.MethodGet, server.URL+"/api/status", nil)
	if err != nil {
		t.Fatalf("create status request: %v", err)
	}
	request.AddCookie(cookies[0])
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("GET authenticated status: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("authenticated status code = %d, want %d", response.StatusCode, http.StatusOK)
	}
	var status webUICaptureStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Version != releaseVersion || status.Interface != "wlan0 WIFI" {
		t.Fatalf("unexpected status: version=%q interface=%q", status.Version, status.Interface)
	}

	gpsRequest, err := http.NewRequest(http.MethodGet, server.URL+"/api/gps", nil)
	if err != nil {
		t.Fatalf("create GPS request: %v", err)
	}
	gpsRequest.AddCookie(cookies[0])
	gpsResponse, err := http.DefaultClient.Do(gpsRequest)
	if err != nil {
		t.Fatalf("GET authenticated GPS status: %v", err)
	}
	defer gpsResponse.Body.Close()
	if gpsResponse.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GPS status code = %d, want %d", gpsResponse.StatusCode, http.StatusOK)
	}
	var gpsStatus GPSStatus
	if err := json.NewDecoder(gpsResponse.Body).Decode(&gpsStatus); err != nil {
		t.Fatalf("decode GPS status: %v", err)
	}
	if gpsStatus.State != "NOT_FOUND" || gpsStatus.Receiver == "" {
		t.Fatalf("unexpected initial GPS status: %+v", gpsStatus)
	}
}

func TestWebUILoginOverlayCanBeHiddenAndStartsWithLCDTheme(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	ctl.SetTheme("Green")
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("GET page: %v", err)
	}
	defer response.Body.Close()
	page, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read page: %v", err)
	}
	content := string(page)
	if !strings.Contains(content, `.hidden { display: none !important; }`) {
		t.Fatal("page does not define the hidden utility class required to dismiss the login overlay")
	}
	if !strings.Contains(content, `<html lang="en" data-theme="Green" data-monochrome="false" data-inverted="false">`) {
		t.Fatal("initial page does not select the active LCD theme before first paint")
	}
	wantTheme := `:root[data-theme][data-monochrome][data-inverted]{--accent:` + rgb565Hex(palettes["Green"].accent)
	if !strings.Contains(content, wantTheme) {
		t.Fatalf("initial page does not include the active LCD theme; expected %q", wantTheme)
	}
	if !strings.Contains(content, `id="login-wrap"`) || !strings.Contains(content, `loginWrap.classList.add("hidden")`) {
		t.Fatal("login overlay markup or successful-login hide action is missing")
	}
}

func TestWebUIInversionStartsInLightPaletteAndTracksStatus(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	ctl.SetTheme("Amber")
	ctl.SetInvertColors(true)
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("GET page: %v", err)
	}
	defer response.Body.Close()
	page, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read page: %v", err)
	}
	content := string(page)
	if !strings.Contains(content, `data-theme="Amber" data-monochrome="false" data-inverted="true"`) {
		t.Fatal("initial page does not enable the inverted display palette before first paint")
	}
	wantAccent := `--accent:` + rgb565Hex(^palettes["Amber"].accent)
	if !strings.Contains(content, wantAccent) {
		t.Fatalf("initial inverted palette does not include the LCD's complementary accent %q", wantAccent)
	}
	for _, selector := range []string{
		`:root[data-inverted="true"]`,
		`:root[data-theme="Amber"][data-inverted="true"]`,
		`:root[data-monochrome="true"][data-inverted="true"]`,
		`color-scheme: light`,
		`root.dataset.inverted = String(Boolean(data.invertColors))`,
	} {
		if !strings.Contains(content, selector) {
			t.Errorf("inverted WebUI palette is missing %q", selector)
		}
	}
}

func TestWebUIHasIndependentColorPalettes(t *testing.T) {
	page, err := webUIFiles.ReadFile("webui/index.html")
	if err != nil {
		t.Fatalf("read embedded WebUI page: %v", err)
	}
	content := string(page)
	for _, theme := range []string{"Green", "Amber", "Blue"} {
		selector := `:root[data-theme="` + theme + `"]`
		if !strings.Contains(content, selector) {
			t.Errorf("WebUI does not define a dedicated %s palette", theme)
		}
	}
	if !strings.Contains(content, `:root {`) {
		t.Fatal("WebUI default Teal palette is missing")
	}
	for _, token := range []string{"--bg:", "--surface:", "--line:", "--sidebar:", "--input-bg:", "--login-card:", "--bar-track:", "--table-head:"} {
		if !strings.Contains(content, token) {
			t.Errorf("WebUI palette is missing %s", token)
		}
	}
}

func TestWebUIHandlerRejectsPauseWithoutOpenCapture(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	loginBody := strings.NewReader(`{"pin":"12345678"}`)
	response, err := http.Post(server.URL+"/api/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	cookies := response.Cookies()
	response.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("login did not set a session cookie")
	}

	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/capture/pause", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("create pause request: %v", err)
	}
	request.AddCookie(cookies[0])
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST pause: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("pause status = %d, want %d: %s", response.StatusCode, http.StatusConflict, body)
	}
}

func TestNewUIPlacesManagementItemsInManagementFolder(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	u := newUI(ctl)
	var management *menuItem
	for _, item := range u.items {
		if item.label == "Management" {
			management = item
			break
		}
	}
	if management == nil {
		t.Fatal("Management folder missing from root menu")
	}
	children := management.children
	if management.childrenFn != nil {
		children = management.childrenFn()
	}
	labels := make(map[string]*menuItem, len(children))
	for _, item := range children {
		labels[item.label] = item
	}
	for _, label := range []string{"WebUI", "Plugins", "Diagnostics", "Display", "System"} {
		if labels[label] == nil {
			t.Errorf("Management folder missing %q", label)
		}
	}
	if labels["WebUI"] != nil && (labels["WebUI"].icon == nil || labels["WebUI"].childrenFn == nil) {
		t.Fatal("WebUI folder is missing its icon or toggle control")
	}
	for _, item := range u.items {
		if item.label == "WebUI" || item.label == "Plugins" || item.label == "Diagnostics" || item.label == "Display" || item.label == "System" {
			t.Errorf("%q should no longer be a root menu item", item.label)
		}
	}
}

func TestSelectWebUIInterfacePrefersDefaultRoute(t *testing.T) {
	interfaces := []webUIInterface{
		{Name: "eth0", IPv4: "192.0.2.10"},
		{Name: "wlan0", IPv4: "192.0.2.20"},
	}
	selected, ok := selectWebUIInterface(interfaces, "wlan0")
	if !ok || selected.Name != "wlan0" {
		t.Fatalf("selected interface = %#v, %v; want wlan0", selected, ok)
	}
	selected, ok = selectWebUIInterface(interfaces, "missing0")
	if !ok || selected.Name != "eth0" {
		t.Fatalf("fallback interface = %#v, %v; want eth0", selected, ok)
	}
	if _, ok := selectWebUIInterface(nil, ""); ok {
		t.Fatal("empty interface list unexpectedly selected an interface")
	}
}

func TestDefaultRouteInterface(t *testing.T) {
	path := t.TempDir() + "/route"
	content := "Iface Destination Gateway Flags RefCnt Use Metric Mask\n" +
		"wlan0 00000000 0101A8C0 0003 0 0 20 00000000 0 0 0\n" +
		"eth0 00000000 0101A8C0 0003 0 0 5 00000000 0 0 0\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultRouteInterface(path); got != "eth0" {
		t.Fatalf("default route interface = %q, want eth0", got)
	}
}

func TestWebUIThemeAccentFollowsLCDPalette(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	ctl.SetTheme("Green")
	accent, _, _, _ := currentWebUITheme(ctl)
	if want := rgb565Hex(palettes["Green"].accent); accent != want {
		t.Fatalf("green WebUI accent = %q, want %q", accent, want)
	}
	ctl.SetInvertColors(true)
	accent, _, _, _ = currentWebUITheme(ctl)
	if want := rgb565Hex(^palettes["Green"].accent); accent != want {
		t.Fatalf("inverted green WebUI accent = %q, want %q", accent, want)
	}
	ctl.SetInvertColors(false)
	ctl.SetMonochrome(true)
	accent, muted, panel, panelAlt := currentWebUITheme(ctl)
	if want := rgb565Hex(rgb565(255, 255, 255)); accent != want {
		t.Fatalf("monochrome WebUI accent = %q, want %q", accent, want)
	}
	for name, color := range map[string]string{
		"accent": accent, "muted accent": muted, "panel": panel, "alternate panel": panelAlt,
	} {
		if len(color) != 7 || color[1:3] != color[3:5] || color[3:5] != color[5:7] {
			t.Errorf("monochrome %s color %q is not neutral grayscale", name, color)
		}
	}
}

func TestWebUIMonochromePaletteCoversSemanticColors(t *testing.T) {
	page, err := webUIFiles.ReadFile("webui/index.html")
	if err != nil {
		t.Fatalf("read embedded WebUI page: %v", err)
	}
	content := string(page)
	start := strings.Index(content, `:root[data-monochrome="true"] {`)
	if start < 0 {
		t.Fatal("monochrome palette selector is missing")
	}
	remainder := content[start:]
	end := strings.Index(remainder, "\n    }")
	if end < 0 {
		t.Fatal("monochrome palette block is not closed")
	}
	palette := remainder[:end]
	for _, token := range []string{
		"--accent:", "--accent-muted:", "--panel:", "--panel-alt:",
		"--danger:", "--warning:", "--danger-line:", "--danger-bg:",
		"--warning-line:", "--warning-bg:", "--danger-button-text:",
		"--danger-button-line:", "--danger-button-bg:",
	} {
		if !strings.Contains(palette, token) {
			t.Errorf("monochrome palette is missing %s", token)
		}
	}
	_, warning, found := strings.Cut(content, ".state.warn {")
	if !found {
		t.Fatal("missing warning rule")
	}
	rule, _, _ := strings.Cut(warning, "}")
	for _, token := range []string{"var(--warning)", "var(--warning-line)", "var(--warning-bg)"} {
		if !strings.Contains(rule, token) {
			t.Errorf("warning rule missing %s", token)
		}
	}
	if !strings.Contains(content, `.btn.danger { border-color: var(--danger-button-line); color: var(--danger-button-text); background: var(--danger-button-bg); }`) {
		t.Error("danger buttons do not use theme-aware grayscale tokens")
	}
	if !strings.Contains(content, `data.monochrome ? (data.invertColors ? "MONOCHROME · INVERTED" : "MONOCHROME")`) {
		t.Error("display theme label does not identify monochrome mode")
	}
}

func TestWebUISettingsEndpointUpdatesLCDTheme(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	loginResponse, err := http.Post(server.URL+"/api/login", "application/json", strings.NewReader(`{"pin":"12345678"}`))
	if err != nil {
		t.Fatal(err)
	}
	cookies := loginResponse.Cookies()
	loginResponse.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("login did not set a session cookie")
	}

	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/settings", strings.NewReader(`{"theme":"Green"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookies[0])
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("settings status = %d: %s", response.StatusCode, body)
	}
	var status webUICaptureStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.Theme != "Green" || status.Accent != rgb565Hex(palettes["Green"].accent) {
		t.Fatalf("theme response = %q %q", status.Theme, status.Accent)
	}

	toggleRequest, err := http.NewRequest(http.MethodPost, server.URL+"/api/settings", strings.NewReader(`{"gpsEnabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	toggleRequest.Header.Set("Content-Type", "application/json")
	toggleRequest.AddCookie(cookies[0])
	toggleResponse, err := http.DefaultClient.Do(toggleRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer toggleResponse.Body.Close()
	if toggleResponse.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(toggleResponse.Body)
		t.Fatalf("GPS toggle status = %d: %s", toggleResponse.StatusCode, body)
	}
	var toggled webUICaptureStatus
	if err := json.NewDecoder(toggleResponse.Body).Decode(&toggled); err != nil {
		t.Fatal(err)
	}
	if toggled.GPSEnabled || ctl.GPSStatus().State != "DISABLED" {
		t.Fatalf("GPS setting endpoint did not stop the receiver: status=%+v GPS=%+v", toggled, ctl.GPSStatus())
	}
}

func TestWebUIAnalyzerRejectsUnknownAccessPointSort(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	loginBody := strings.NewReader(`{"pin":"12345678"}`)
	response, err := http.Post(server.URL+"/api/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	cookies := response.Cookies()
	response.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("login did not set a session cookie")
	}

	request, err := http.NewRequest(http.MethodGet, server.URL+"/api/analyzer?sort=unknown", nil)
	if err != nil {
		t.Fatalf("create analyzer request: %v", err)
	}
	request.AddCookie(cookies[0])
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("GET analyzer: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("analyzer status = %d, want %d", response.StatusCode, http.StatusBadRequest)
	}
}

func TestNormalizeWebUIPIN(t *testing.T) {
	for input, want := range map[string]string{
		"12345678":       "12345678",
		"1234 5678":      "12345678",
		"1234-5678":      "12345678",
		" 12345678 ":     "12345678",
		"1234\t5678":     "12345678",
		"1234\u00a05678": "12345678",
		"1234–5678":      "12345678",
		"1234−5678":      "12345678",
		"1234x5678":      "",
		"1234567":        "1234567",
	} {
		if got := normalizeWebUIPIN(input); got != want {
			t.Errorf("normalizeWebUIPIN(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestWebUIMenuHasSingleServerToggleAndNoMinimize(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	u := newUI(ctl)
	openFolder(t, u, "Management")
	var webFolder *menuItem
	for _, item := range u.items {
		if item.label == "WebUI" {
			webFolder = item
			break
		}
	}
	if webFolder == nil {
		t.Fatal("WebUI folder not found")
	}
	items := webFolder.childrenFn()
	if len(items) != 1 || items[0].label != "WebUI server" {
		t.Fatalf("WebUI OFF menu = %#v, want only WebUI server toggle", items)
	}
}

func TestWebUIMenuShowsCompactIPAndMasksPINOnWeb(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := &webUIServer{
		server:  &http.Server{},
		iface:   "lo",
		address: "http://127.0.0.1:8080",
		pin:     "12345678",
	}
	u := newUI(ctl)
	u.webUI = server
	items := u.webUIItems()
	labels := make(map[string]bool, len(items))
	for _, item := range items {
		labels[item.label] = true
		if item.label == "IP" && strings.Contains(item.value(), "http://") {
			t.Fatalf("IP menu value contains URL scheme: %q", item.value())
		}
	}
	if !labels["IP"] || labels["URL"] {
		t.Fatalf("WebUI menu labels = %#v, want IP and no URL", labels)
	}
	page, err := webUIFiles.ReadFile("webui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), `id="pin" type="password"`) {
		t.Fatal("WebUI login input is not masked")
	}
}

func TestWebUILoginDiagnosticsDistinguishFormatAndMismatch(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "test-session-token"))
	defer server.Close()

	for _, tc := range []struct {
		pin        string
		statusCode int
		message    string
	}{
		{pin: "1234", statusCode: http.StatusBadRequest, message: "expected 8 digits, received 4"},
		{pin: "12345679", statusCode: http.StatusUnauthorized, message: "PIN did not match"},
	} {
		body, _ := json.Marshal(webUILoginRequest{PIN: tc.pin})
		response, err := http.Post(server.URL+"/api/login", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatalf("POST login: %v", err)
		}
		responseBody, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil {
			t.Fatalf("read login response: %v", readErr)
		}
		if response.StatusCode != tc.statusCode || !strings.Contains(string(responseBody), tc.message) {
			t.Fatalf("login response = %d %s, want status %d and message %q", response.StatusCode, responseBody, tc.statusCode, tc.message)
		}
	}
}

func TestWebUILoginRoundTripWithCookieJar(t *testing.T) {
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "00123456", "test-session-token"))
	defer server.Close()

	client := &http.Client{Jar: mustCookieJar(t)}
	body := strings.NewReader(`{"pin":"0012-3456"}`)
	response, err := client.Post(server.URL+"/api/login", "application/json", body)
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want %d", response.StatusCode, http.StatusOK)
	}

	response, err = client.Get(server.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET authenticated status: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("authenticated status = %d, want %d", response.StatusCode, http.StatusOK)
	}
}

func mustCookieJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return jar
}

func TestWebUIUsesCapsStatusTypography(t *testing.T) {
	content, err := fs.ReadFile(webUIFiles, "webui/index.html")
	if err != nil {
		t.Fatalf("read WebUI index: %v", err)
	}
	page := string(content)
	for _, selector := range []string{".state {", ".chip {", ".stat-label {", ".eyebrow {", "th {"} {
		start := strings.Index(page, selector)
		if start < 0 {
			t.Fatalf("missing %s style", selector)
		}
		end := strings.Index(page[start:], "}")
		if end < 0 {
			t.Fatalf("unterminated %s style", selector)
		}
		block := page[start : start+end]
		if !strings.Contains(block, "text-transform: uppercase") {
			t.Errorf("%s should use uppercase labels", selector)
		}
	}
	for _, label := range []string{"NO FILE", "NOT CONNECTED", "WAITING FOR FIX", "RESTART REQUIRED", "GPS OFF", "SERIAL OPEN"} {
		if !strings.Contains(page, label) {
			t.Errorf("WebUI is missing caps label %q", label)
		}
	}
}

func TestWebUIPluginEndpointsRequireAuthenticationAndRun(t *testing.T) {
	root := pluginTestDir(t)
	writePluginFixture(t, root, "./run.sh", 0)
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":true,\"message\":\"plugin result\"}'\n"
	if err := os.WriteFile(filepath.Join(root, "sample", "run.sh"), []byte(script), 0o755); err != nil {
		t.Fatalf("write plugin command: %v", err)
	}
	manager := plugin.New(root)
	ctl := newController("wlan0", []int{1, 6, 11}, 300*time.Millisecond, FilterConfig{})
	server := httptest.NewServer(newWebUIHandler(ctl, "12345678", "plugin-test-session", manager))
	defer server.Close()

	response, err := http.Get(server.URL + "/api/plugins")
	if err != nil {
		t.Fatalf("GET unauthenticated plugins: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated plugins status = %d, want %d", response.StatusCode, http.StatusUnauthorized)
	}

	client := &http.Client{Jar: mustCookieJar(t)}
	login, err := client.Post(server.URL+"/api/login", "application/json", strings.NewReader(`{"pin":"12345678"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want %d", login.StatusCode, http.StatusOK)
	}

	response, err = client.Get(server.URL + "/api/plugins")
	if err != nil {
		t.Fatalf("GET plugins: %v", err)
	}
	var listed struct {
		Plugins []plugin.Info `json:"plugins"`
	}
	if err := json.NewDecoder(response.Body).Decode(&listed); err != nil {
		response.Body.Close()
		t.Fatalf("decode plugin list: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || len(listed.Plugins) != 1 || listed.Plugins[0].ID != "sample" {
		t.Fatalf("unexpected plugin list: status=%d plugins=%#v", response.StatusCode, listed.Plugins)
	}

	response, err = client.Post(server.URL+"/api/plugins/run", "application/json", strings.NewReader(`{"pluginId":"sample","actionId":"run","input":{}}`))
	if err != nil {
		t.Fatalf("POST plugin run: %v", err)
	}
	defer response.Body.Close()
	var result plugin.Response
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode plugin result: %v", err)
	}
	if response.StatusCode != http.StatusOK || !result.OK || result.Message != "plugin result" {
		t.Fatalf("plugin run status=%d result=%#v", response.StatusCode, result)
	}
}
