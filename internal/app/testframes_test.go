package app

import "encoding/binary"

// Shared synthetic 802.11 builders for the analysis tests.

// testRadiotap builds a radiotap header carrying Flags, Channel and
// Antenna-Signal, so both the frequency and RSSI extractors are exercised.
func testRadiotap(freqMHz int, rssi int8) []byte {
	rt := make([]byte, 15)
	rt[2] = 15 // length
	binary.LittleEndian.PutUint32(rt[4:8], 1<<1|1<<3|1<<5)
	binary.LittleEndian.PutUint16(rt[10:12], uint16(freqMHz))
	binary.LittleEndian.PutUint16(rt[12:14], 0x0080)
	rt[14] = byte(rssi)
	return rt
}

func testIE(id byte, body ...byte) []byte {
	return append([]byte{id, byte(len(body))}, body...)
}

func testRSN(akms []byte, caps uint16) []byte {
	b := []byte{1, 0}                  // version
	b = append(b, 0x00, 0x0f, 0xac, 4) // group cipher CCMP
	b = append(b, 1, 0, 0x00, 0x0f, 0xac, 4)
	b = append(b, byte(len(akms)), 0)
	for _, t := range akms {
		b = append(b, 0x00, 0x0f, 0xac, t)
	}
	b = append(b, byte(caps), byte(caps>>8))
	return testIE(48, b...)
}

// testBeacon builds an 802.11 beacon (no radiotap) from bssid.
func testBeacon(bssid [6]byte, capability uint16, ies ...[]byte) []byte {
	d := make([]byte, 24+12)
	binary.LittleEndian.PutUint16(d[0:2], 0x0080) // management / beacon
	copy(d[4:10], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(d[10:16], bssid[:])
	copy(d[16:22], bssid[:])
	binary.LittleEndian.PutUint16(d[34:36], capability)
	for _, ie := range ies {
		d = append(d, ie...)
	}
	return d
}

// testDataToAP builds a station->AP data frame (ToDS).
func testDataToAP(bssid, station [6]byte) []byte {
	d := make([]byte, 24+8)
	binary.LittleEndian.PutUint16(d[0:2], 0x0108) // data, ToDS
	copy(d[4:10], bssid[:])
	copy(d[10:16], station[:])
	copy(d[16:22], []byte{0x02, 0, 0, 0, 0, 1})
	return d
}

func withRadiotap(freq int, rssi int8, d []byte) []byte {
	return append(testRadiotap(freq, rssi), d...)
}
