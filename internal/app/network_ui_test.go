package app

import (
	"testing"

	"trufflerr/internal/storage"
)

func TestDeviceListLabelShowsOnlyMAC(t *testing.T) {
	record := storage.DeviceRecord{
		MAC:      "aa:bb:cc:dd:ee:ff",
		Vendor:   "Example Networks",
		Hostname: "example-device",
	}
	if got, want := deviceListLabel(record), "aa:bb:cc:dd:ee:ff"; got != want {
		t.Fatalf("device list label = %q, want MAC only %q", got, want)
	}
}
