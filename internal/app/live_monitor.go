package app

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

// live_monitor.go implements "live monitor": passive, memory-only analysis of
// the frames the socket receives while no PCAPNG file is being recorded.
//
// Before, an idle device decoded nothing, so the Analyzer, Wi-Fi and session
// views were empty until the operator started recording. With live monitor on
// (the default) those views fill immediately, which makes the device useful
// as a survey tool before committing to a capture.
//
// What live monitor deliberately does NOT do while idle:
//
//   - it never writes a PCAPNG file;
//   - it never touches SQLite or the per-vendor indexes (no persistent
//     network history is created from idle observation);
//   - it keeps everything in bounded in-memory structures that vanish on
//     restart or when the operator resets the session.
//
// Recording behaves exactly as before; frames seen while recording feed the
// same session statistics and Wi-Fi inventory on top of the persistent
// network-intelligence records.

// liveMonitorOff is the inverse of the feature flag so the zero value means
// "enabled" and the persisted setting stays backward compatible.
var liveMonitorOff atomic.Bool

func liveMonitorEnabled() bool { return !liveMonitorOff.Load() }

// observeLiveWiFi analyses one radiotap frame without recording it.
func observeLiveWiFi(frame []byte) {
	if !liveMonitorEnabled() {
		return
	}
	dec := frameDecoder{inv: liveAPs}
	info, ok := dec.decodeWiFi(frame, int(atomic.LoadInt32(&currentChannel)), time.Now())
	if !ok {
		return
	}
	livePacketLedger.add(info)
	liveSession.add(info)
	if len(frame) >= 8 {
		rtLen := int(binary.LittleEndian.Uint16(frame[2:4]))
		if rtLen >= 8 && rtLen <= len(frame) {
			observeWiFiSecurityFrame(frame[rtLen:], info.At)
		}
	}
}

// observeLiveEthernet analyses one Ethernet frame without recording it.
func observeLiveEthernet(frame []byte) {
	if !liveMonitorEnabled() {
		return
	}
	info := decodeEthernetPacketInfo(frame)
	livePacketLedger.add(info)
	liveSession.add(info)
	observeEthernetOverview(info)
}

// observeWiFiInventory feeds the access point table from a frame that is
// being recorded. d is the 802.11 portion (radiotap already removed).
func observeWiFiInventory(d []byte, rssi int8, freqMHz int) {
	if len(d) < 24 {
		return
	}
	switch (binary.LittleEndian.Uint16(d[0:2]) >> 2) & 0x3 {
	case frameTypeMgmt:
		liveAPs.ObserveBeacon(d, rssi, freqMHz, int(atomic.LoadInt32(&currentChannel)), time.Now())
		liveAPs.ObserveAssociation(d)
	case frameTypeData:
		liveAPs.ObserveStation(d)
	}
}
