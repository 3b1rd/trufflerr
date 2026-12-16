package app

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Wi-Fi security observations are receive-only. The monitor records bounded,
// in-memory counters and events; it never creates or transmits 802.11 frames.
const (
	wifiSecurityWindow       = time.Minute
	wifiBurstWindow          = 10 * time.Second
	wifiSecurityMaxEvent     = 4096
	wifiSecurityMaxKeys      = 1024
	wifiBurstMaxEventsPerKey = 256
	wifiRecentEventLimit     = 64
	wifiDeauthBurstLimit     = 20 // detection triggers above this count per BSSID / 10 s
	wifiProbeBurstLimit      = 30 // heuristic threshold per station / 10 s
)

type wifiSecuritySnapshot struct {
	DeauthTotal         uint64
	DisassocTotal       uint64
	AuthFailTotal       uint64
	ProbeReqTotal       uint64
	ProbeReqBursts      uint64
	DeauthLastMinute    int
	DisassocLastMinute  int
	AuthFailLastMinute  int
	ProbeReqLastMinute  int
	DeauthBurstDetected bool
	DeauthBurstBSSIDs   []string
	LastEvent           time.Time
	RecentEvents        []string
}

type wifiSecurityEvent struct {
	At      time.Time
	Message string
}

type wifiSecurityMonitor struct {
	mu                  sync.Mutex
	deauthTotal         uint64
	disassocTotal       uint64
	authFailTotal       uint64
	probeReqTotal       uint64
	probeReqBursts      uint64
	deauthEvents        []time.Time
	disassocEvents      []time.Time
	authFailEvents      []time.Time
	probeReqEvents      []time.Time
	deauthByBSSID       map[string][]time.Time
	probeByStation      map[string][]time.Time
	deauthBurstReported map[string]time.Time
	probeBurstReported  map[string]time.Time
	recentEvents        []wifiSecurityEvent
	apProfiles          map[string]string
	profileChanged      map[string]struct{}
	lastEvent           time.Time
}

var liveWiFiSecurity wifiSecurityMonitor

// observeFrame interprets only receive-side management frame metadata. For
// Authentication frames it checks the actual status-code field, rather than
// treating every Authentication exchange as a failed authentication.
func (m *wifiSecurityMonitor) observeFrame(frame []byte, at time.Time) {
	if len(frame) < 24 {
		return
	}
	fc := binary.LittleEndian.Uint16(frame[:2])
	if (fc>>2)&0x3 != frameTypeMgmt {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	subtype := (fc >> 4) & 0x0f
	bssid := formatMACBytes(frame[16:22])
	source := formatMACBytes(frame[10:16])

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	m.pruneLocked(at)
	if subtype == subtypeBeacon || subtype == subtypeProbeResp {
		m.observeAPProfileLocked(frame, bssid, at)
	}

	switch subtype {
	case 12: // Deauthentication
		m.deauthTotal++
		m.deauthEvents = appendBoundedTime(m.deauthEvents, at, wifiSecurityMaxEvent)
		events := appendBoundedTimeByKey(m.deauthByBSSID, bssid, at, wifiSecurityMaxKeys)
		if count := len(events); count > wifiDeauthBurstLimit {
			if last, reported := m.deauthBurstReported[bssid]; !reported || at.Sub(last) >= wifiBurstWindow {
				m.deauthBurstReported[bssid] = at
				m.addEventLocked(at, fmt.Sprintf("Deauthentication burst: %s (%d frames / 10 s)", bssid, count))
			}
		}
	case 10: // Disassociation
		m.disassocTotal++
		m.disassocEvents = appendBoundedTime(m.disassocEvents, at, wifiSecurityMaxEvent)
	case 11: // Authentication; status code is the third little-endian u16
		if len(frame) < 30 {
			return
		}
		status := binary.LittleEndian.Uint16(frame[28:30])
		if status != 0 {
			m.authFailTotal++
			m.authFailEvents = appendBoundedTime(m.authFailEvents, at, wifiSecurityMaxEvent)
			m.addEventLocked(at, fmt.Sprintf("Authentication failure observed: %s → %s (status %d)", source, bssid, status))
		}
	case 4: // Probe Request
		m.probeReqTotal++
		m.probeReqEvents = appendBoundedTime(m.probeReqEvents, at, wifiSecurityMaxEvent)
		events := appendBoundedTimeByKey(m.probeByStation, source, at, wifiSecurityMaxKeys)
		if count := len(events); count > wifiProbeBurstLimit {
			if last, reported := m.probeBurstReported[source]; !reported || at.Sub(last) >= wifiBurstWindow {
				m.probeBurstReported[source] = at
				m.probeReqBursts++
				m.addEventLocked(at, fmt.Sprintf("Probe-request burst: %s (%d frames / 10 s)", source, count))
			}
		}
	default:
		return
	}
	m.lastEvent = at
}

func (m *wifiSecurityMonitor) ensureMapsLocked() {
	if m.deauthByBSSID == nil {
		m.deauthByBSSID = make(map[string][]time.Time)
	}
	if m.probeByStation == nil {
		m.probeByStation = make(map[string][]time.Time)
	}
	if m.deauthBurstReported == nil {
		m.deauthBurstReported = make(map[string]time.Time)
	}
	if m.probeBurstReported == nil {
		m.probeBurstReported = make(map[string]time.Time)
	}
	if m.apProfiles == nil {
		m.apProfiles = make(map[string]string)
	}
	if m.profileChanged == nil {
		m.profileChanged = make(map[string]struct{})
	}
}

func appendBoundedTimeByKey(events map[string][]time.Time, key string, at time.Time, maxKeys int) []time.Time {
	current, exists := events[key]
	if !exists && len(events) >= maxKeys {
		return nil
	}
	current = appendBoundedTime(current, at, wifiBurstMaxEventsPerKey)
	events[key] = current
	return current
}

func (m *wifiSecurityMonitor) observeAPProfileLocked(frame []byte, bssid string, at time.Time) {
	if len(frame) < 24+beaconFixedParams {
		return
	}
	capability := binary.LittleEndian.Uint16(frame[24+10 : 24+12])
	info := parseBeaconIEs(capability, frame[24+beaconFixedParams:])
	profile := strings.ToUpper(info.Security) + "/" + strings.ToUpper(info.Cipher) + "/" + strings.ToLower(info.PMF)
	previous, exists := m.apProfiles[bssid]
	if !exists && len(m.apProfiles) >= wifiSecurityMaxKeys {
		return
	}
	if exists && previous != profile {
		if len(m.profileChanged) < wifiSecurityMaxKeys {
			m.profileChanged[bssid] = struct{}{}
		}
		m.addEventLocked(at, fmt.Sprintf("AP security profile changed: %s (%s → %s)", bssid, previous, profile))
	}
	m.apProfiles[bssid] = profile
}

func (m *wifiSecurityMonitor) changedAPProfileBSSIDs() map[string]struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[string]struct{}, len(m.profileChanged))
	for bssid := range m.profileChanged {
		result[bssid] = struct{}{}
	}
	return result
}

func (m *wifiSecurityMonitor) addEventLocked(at time.Time, message string) {
	if len(m.recentEvents) >= wifiRecentEventLimit {
		copy(m.recentEvents, m.recentEvents[1:])
		m.recentEvents = m.recentEvents[:wifiRecentEventLimit-1]
	}
	m.recentEvents = append(m.recentEvents, wifiSecurityEvent{At: at, Message: message})
	m.lastEvent = at
}

func appendBoundedTime(events []time.Time, at time.Time, limit int) []time.Time {
	if len(events) >= limit {
		copy(events, events[len(events)-limit+1:])
		events = events[:limit-1]
	}
	return append(events, at)
}

func pruneSecurityEvents(events []time.Time, cutoff time.Time) []time.Time {
	first := 0
	for first < len(events) && events[first].Before(cutoff) {
		first++
	}
	if first == 0 {
		return events
	}
	copy(events, events[first:])
	return events[:len(events)-first]
}

func pruneSecurityMap(events map[string][]time.Time, cutoff time.Time) {
	for key, values := range events {
		values = pruneSecurityEvents(values, cutoff)
		if len(values) == 0 {
			delete(events, key)
		} else {
			events[key] = values
		}
	}
}

func pruneSecurityMarks(marks map[string]time.Time, cutoff time.Time) {
	for key, at := range marks {
		if at.Before(cutoff) {
			delete(marks, key)
		}
	}
}

func (m *wifiSecurityMonitor) pruneLocked(now time.Time) {
	m.deauthEvents = pruneSecurityEvents(m.deauthEvents, now.Add(-wifiSecurityWindow))
	m.disassocEvents = pruneSecurityEvents(m.disassocEvents, now.Add(-wifiSecurityWindow))
	m.authFailEvents = pruneSecurityEvents(m.authFailEvents, now.Add(-wifiSecurityWindow))
	m.probeReqEvents = pruneSecurityEvents(m.probeReqEvents, now.Add(-wifiSecurityWindow))
	burstCutoff := now.Add(-wifiBurstWindow)
	pruneSecurityMap(m.deauthByBSSID, burstCutoff)
	pruneSecurityMap(m.probeByStation, burstCutoff)
	pruneSecurityMarks(m.deauthBurstReported, burstCutoff)
	pruneSecurityMarks(m.probeBurstReported, burstCutoff)
}

func (m *wifiSecurityMonitor) snapshot(now time.Time) wifiSecuritySnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureMapsLocked()
	m.pruneLocked(now)
	burstBSSIDs := make([]string, 0)
	for bssid, events := range m.deauthByBSSID {
		if len(events) > wifiDeauthBurstLimit {
			burstBSSIDs = append(burstBSSIDs, bssid)
		}
	}
	sort.Strings(burstBSSIDs)
	recent := make([]string, 0, len(m.recentEvents))
	cutoff := now.Add(-wifiSecurityWindow)
	for _, event := range m.recentEvents {
		if !event.At.Before(cutoff) {
			recent = append(recent, event.At.Format("15:04:05")+" · "+event.Message)
		}
	}
	return wifiSecuritySnapshot{
		DeauthTotal: m.deauthTotal, DisassocTotal: m.disassocTotal,
		AuthFailTotal: m.authFailTotal, ProbeReqTotal: m.probeReqTotal,
		ProbeReqBursts:   m.probeReqBursts,
		DeauthLastMinute: len(m.deauthEvents), DisassocLastMinute: len(m.disassocEvents),
		AuthFailLastMinute: len(m.authFailEvents), ProbeReqLastMinute: len(m.probeReqEvents),
		DeauthBurstDetected: len(burstBSSIDs) > 0, DeauthBurstBSSIDs: burstBSSIDs,
		LastEvent: m.lastEvent, RecentEvents: recent,
	}
}

func (m *wifiSecurityMonitor) reset() {
	m.mu.Lock()
	m.deauthTotal, m.disassocTotal, m.authFailTotal = 0, 0, 0
	m.probeReqTotal, m.probeReqBursts = 0, 0
	m.deauthEvents, m.disassocEvents = nil, nil
	m.authFailEvents, m.probeReqEvents = nil, nil
	m.deauthByBSSID = make(map[string][]time.Time)
	m.probeByStation = make(map[string][]time.Time)
	m.deauthBurstReported = make(map[string]time.Time)
	m.probeBurstReported = make(map[string]time.Time)
	m.recentEvents = nil
	m.apProfiles = make(map[string]string)
	m.profileChanged = make(map[string]struct{})
	m.lastEvent = time.Time{}
	m.mu.Unlock()
}

type ssidProfileConflict struct {
	SSID string
	APs  []APRecord
}

// ssidProfileMismatches groups one SSID advertised with different security or
// PMF profiles. This is a review candidate, not proof of an impersonating AP.
func ssidProfileMismatches(aps []APRecord) []ssidProfileConflict {
	groups := make(map[string][]APRecord)
	profiles := make(map[string]map[string]struct{})
	for _, ap := range aps {
		ssid := strings.TrimSpace(ap.SSID)
		if ap.Hidden || ssid == "" || ssid == "<hidden>" || strings.HasPrefix(ssid, "<") {
			continue
		}
		groups[ssid] = append(groups[ssid], ap)
		profile := strings.ToUpper(ap.Security) + "/" + strings.ToUpper(ap.Cipher) + "/" + strings.ToLower(ap.PMF)
		if profiles[ssid] == nil {
			profiles[ssid] = make(map[string]struct{})
		}
		profiles[ssid][profile] = struct{}{}
	}

	out := make([]ssidProfileConflict, 0)
	for ssid, group := range groups {
		if len(group) < 2 || len(profiles[ssid]) < 2 {
			continue
		}
		sort.Slice(group, func(i, j int) bool { return group[i].BSSID < group[j].BSSID })
		out = append(out, ssidProfileConflict{SSID: ssid, APs: group})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].SSID) < strings.ToLower(out[j].SSID) })
	return out
}

func liveSSIDProfileMismatches() []ssidProfileConflict {
	return ssidProfileMismatches(liveAPs.Snapshot(APSortName))
}

func vendorDiverseSSIDAccessPoints(aps []APRecord) []APRecord {
	groups := make(map[string][]APRecord)
	vendors := make(map[string]map[string]struct{})
	for _, ap := range aps {
		ssid := strings.TrimSpace(ap.SSID)
		vendor := strings.TrimSpace(ap.Vendor)
		if ap.Hidden || ssid == "" || ssid == "<hidden>" || strings.HasPrefix(ssid, "<") || vendor == "" {
			continue
		}
		groups[ssid] = append(groups[ssid], ap)
		if vendors[ssid] == nil {
			vendors[ssid] = make(map[string]struct{})
		}
		vendors[ssid][strings.ToLower(vendor)] = struct{}{}
	}
	out := make([]APRecord, 0)
	for ssid, group := range groups {
		if len(group) < 2 || len(vendors[ssid]) < 2 {
			continue
		}
		unique := make(map[string]struct{})
		for _, ap := range group {
			unique[strings.ToUpper(ap.BSSID)] = struct{}{}
		}
		if len(unique) < 2 {
			continue
		}
		out = append(out, group...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SSID == out[j].SSID {
			return out[i].BSSID < out[j].BSSID
		}
		return strings.ToLower(out[i].SSID) < strings.ToLower(out[j].SSID)
	})
	return out
}

func includeChangedAPProfiles(suspicious, aps []APRecord, changed map[string]struct{}) []APRecord {
	seen := make(map[string]struct{}, len(suspicious))
	for _, ap := range suspicious {
		seen[strings.ToUpper(ap.BSSID)] = struct{}{}
	}
	for _, ap := range aps {
		id := strings.ToUpper(ap.BSSID)
		if _, ok := changed[id]; !ok {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		suspicious = append(suspicious, ap)
		seen[id] = struct{}{}
	}
	sort.Slice(suspicious, func(i, j int) bool {
		if suspicious[i].SSID == suspicious[j].SSID {
			return suspicious[i].BSSID < suspicious[j].BSSID
		}
		return strings.ToLower(suspicious[i].SSID) < strings.ToLower(suspicious[j].SSID)
	})
	return suspicious
}

func classifySecurityAPs(aps []APRecord) (suspicious, rogue, open, weak, pmfNotAdvertised []APRecord) {
	suspicious = make([]APRecord, 0)
	open = make([]APRecord, 0)
	weak = make([]APRecord, 0)
	pmfNotAdvertised = make([]APRecord, 0)
	profileIDs := make(map[string]struct{})
	for _, conflict := range ssidProfileMismatches(aps) {
		for _, ap := range conflict.APs {
			profileIDs[strings.ToUpper(ap.BSSID)] = struct{}{}
		}
	}
	rogue = vendorDiverseSSIDAccessPoints(aps)
	for _, ap := range aps {
		id := strings.ToUpper(ap.BSSID)
		if _, ok := profileIDs[id]; ok {
			suspicious = append(suspicious, ap)
		}
		security := strings.ToUpper(strings.TrimSpace(ap.Security))
		if security == secOpen {
			open = append(open, ap)
		}
		cipher := strings.ToUpper(strings.TrimSpace(ap.Cipher))
		if security == secWEP || strings.Contains(security, "TKIP") || strings.Contains(cipher, "TKIP") || strings.Contains(cipher, "WEP") {
			weak = append(weak, ap)
		}
		pmfRelevant := strings.Contains(security, "WPA2") || strings.Contains(security, "WPA3") || security == "OWE"
		if pmfRelevant && strings.TrimSpace(ap.PMF) == "" {
			pmfNotAdvertised = append(pmfNotAdvertised, ap)
		}
	}
	return suspicious, rogue, open, weak, pmfNotAdvertised
}

func observeWiFiSecurityFrame(frame []byte, at time.Time) {
	liveWiFiSecurity.observeFrame(frame, at)
}
