package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withWorkingDir(t *testing.T) {
	t.Helper()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldWD); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
}

func TestVendorIndexWritesFinalFileSizeToFlatConf(t *testing.T) {
	withWorkingDir(t)
	if err := EnsureStorageDirs(); err != nil {
		t.Fatal(err)
	}
	capturePath := filepath.Join(PcapDir, "20261211_120000.pcapng")
	payload := []byte("pcapng-test")
	if err := os.WriteFile(capturePath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	index := NewVendorIndex()
	index.BeginCaptureFile(capturePath)
	index.NoteVendorSighting("Example Networks, Inc.")
	index.Flush()

	configPath := filepath.Join(VendorRootDir, "Example_Networks_Inc.conf")
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read vendor config: %v", err)
	}
	want := "20261211_120000.pcapng\t11"
	if !strings.Contains(string(contents), want) {
		t.Fatalf("config %q does not contain %q", contents, want)
	}
	if _, err := os.Stat(filepath.Join(VendorRootDir, "Example_Networks_Inc")); !os.IsNotExist(err) {
		t.Fatalf("unexpected per-vendor directory remains, stat error = %v", err)
	}
}

func TestEnsureStorageDirsMigratesLegacyVendorFolders(t *testing.T) {
	withWorkingDir(t)
	if err := os.MkdirAll(filepath.Join(VendorRootDir, "Legacy_Vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	legacyIndex := filepath.Join(VendorRootDir, "Legacy_Vendor", "index.txt")
	if err := os.WriteFile(legacyIndex, []byte("# old index\na.pcapng\t100\nb.pcapng\t200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	flatConfig := filepath.Join(VendorRootDir, "Legacy_Vendor.conf")
	if err := os.WriteFile(flatConfig, []byte("# current index\nb.pcapng\t250\nc.pcapng\t300\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := EnsureStorageDirs(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(flatConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a.pcapng\t100", "b.pcapng\t250", "c.pcapng\t300"} {
		if !strings.Contains(string(contents), want) {
			t.Errorf("migrated config %q does not contain %q", contents, want)
		}
	}
	if _, err := os.Stat(filepath.Join(VendorRootDir, "Legacy_Vendor")); !os.IsNotExist(err) {
		t.Errorf("legacy vendor directory still exists, stat error = %v", err)
	}
}

func TestRemoveCaptureFromFlatVendorConfigs(t *testing.T) {
	withWorkingDir(t)
	if err := EnsureStorageDirs(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(VendorRootDir, "Example.conf")
	if err := writeIndexFile(configPath, map[string]int64{
		"keep.pcapng":   10,
		"remove.pcapng": 20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCaptureFromVendorIndexes(filepath.Join(PcapDir, "remove.pcapng")); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "remove.pcapng") || !strings.Contains(string(contents), "keep.pcapng") {
		t.Fatalf("unexpected vendor config contents after deletion: %q", contents)
	}
}

func TestListAndReadVendorConfigFiles(t *testing.T) {
	withWorkingDir(t)
	if err := os.MkdirAll(VendorRootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(VendorRootDir, "Zeta.conf"), []byte("z.pcapng\t30\na.pcapng\t10\nmalformed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(VendorRootDir, "Alpha.conf"), []byte("b.pcapng\t20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(VendorRootDir, "ignored.txt"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(VendorRootDir, "Folder.conf"), 0o755); err != nil {
		t.Fatal(err)
	}

	names, err := ListVendorConfigFiles()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(names, "|"), "Alpha.conf|Zeta.conf"; got != want {
		t.Fatalf("vendor config files = %q, want %q", got, want)
	}

	entries, err := ReadVendorConfig("Zeta.conf")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0] != (VendorCaptureEntry{Filename: "a.pcapng", Size: 10}) || entries[1] != (VendorCaptureEntry{Filename: "z.pcapng", Size: 30}) {
		t.Fatalf("vendor config entries = %#v", entries)
	}
	if _, err := ReadVendorConfig("../outside.conf"); err == nil {
		t.Fatal("expected path traversal name to be rejected")
	}
}

func TestSanitizeVendorFileName(t *testing.T) {
	for input, want := range map[string]string{
		"TP-Link Technologies": "TP_Link_Technologies",
		"  Example / Vendor  ": "Example_Vendor",
		"":                     "",
	} {
		if got := SanitizeVendorFileName(input); got != want {
			t.Errorf("SanitizeVendorFileName(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestVendorConfigIncludesGPSMetadataWithoutBreakingLegacyEntryFormat(t *testing.T) {
	withWorkingDir(t)
	if err := EnsureStorageDirs(); err != nil {
		t.Fatal(err)
	}
	capturePath := filepath.Join(PcapDir, "gps-session.pcapng")
	if err := os.WriteFile(capturePath, []byte("pcapng"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := NewVendorIndex()
	index.BeginCaptureFile(capturePath)
	index.NoteVendorSightingGPS("Example Networks", &GPSObservation{
		Latitude: 48.1173, Longitude: 11.5166667, HDOP: 0.9,
		Satellites: 8, ObservedAt: time.Unix(1_800_000_000, 0),
	})
	index.Flush()

	configPath := filepath.Join(VendorRootDir, "Example_Networks.conf")
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read vendor config: %v", err)
	}
	text := string(contents)
	if !strings.Contains(text, "gps-session.pcapng\t6") || !strings.Contains(text, "# GPS\tgps-session.pcapng\t48.1173000\t11.5166667\t0.90\t8\t1\t1800000000") {
		t.Fatalf("vendor config does not contain capture and GPS metadata: %s", text)
	}
	entries, err := ReadVendorConfig("Example_Networks.conf")
	if err != nil {
		t.Fatalf("read vendor config entries: %v", err)
	}
	if len(entries) != 1 || entries[0].GPSObservations != 1 || entries[0].Latitude != 48.1173 || entries[0].Satellites != 8 {
		t.Fatalf("vendor GPS metadata not decoded: %#v", entries)
	}
	if err := RemoveCaptureFromVendorIndexes(capturePath); err != nil {
		t.Fatalf("remove capture from vendor index: %v", err)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("vendor config should be removed after its last capture, stat error=%v", err)
	}
}
