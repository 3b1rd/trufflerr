package app

import (
	"testing"
	"time"
)

// Network frames are untrusted input. These fuzz targets assert only that no
// decoder panics or reads out of bounds, whatever bytes arrive. Run with:
//
//	go test ./internal/app -run XXX -fuzz FuzzDecodeEthernet -fuzztime 30s

func FuzzDecodeEthernet(f *testing.F) {
	f.Add(testEthernetIPv4Frame(6, 40000, 80, 0))
	f.Add(testEthernetIPv4Frame(17, 5353, 5353, 100))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, frame []byte) {
		info := decodeEthernetPacketInfo(frame)
		liveSessionForFuzz.Add(info)
	})
}

func FuzzDecodeWiFi(f *testing.F) {
	beacon := testBeacon(testBSSID, capabilityPrivacy, testIE(0, 'x'), testRSN([]byte{2, 8}, 0), testIE(3, 6))
	f.Add(withRadiotap(2437, -40, beacon))
	f.Add(withRadiotap(5180, -70, testDataToAP(testBSSID, testSTA)))
	f.Add(testIPv4DataFrame(6, 40000, 80))
	f.Fuzz(func(t *testing.T, frame []byte) {
		dec := frameDecoder{inv: newAPInventory()}
		if info, ok := dec.decodeWiFi(frame, 6, time.Time{}); ok {
			liveSessionForFuzz.Add(info)
		}
	})
}

func FuzzBeaconIEs(f *testing.F) {
	f.Add(uint16(capabilityPrivacy), append(testIE(0, 'a'), testRSN([]byte{8}, 0)...))
	f.Fuzz(func(t *testing.T, capability uint16, ies []byte) {
		parseBeaconIEs(capability, ies)
	})
}

func FuzzRadiotap(f *testing.F) {
	f.Add(testRadiotap(2412, -50))
	f.Fuzz(func(t *testing.T, rt []byte) {
		extractRSSI(rt)
		extractRadiotapFrequency(rt)
	})
}

var liveSessionForFuzz = newTrafficAnalyzer()
