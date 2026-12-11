package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVendorIndexWritesFinalFileSize(t *testing.T) {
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

	indexPath := filepath.Join(VendorRootDir, "Example_Networks_Inc", "index.txt")
	contents, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read vendor index: %v", err)
	}
	want := "20261211_120000.pcapng\t11"
	if !strings.Contains(string(contents), want) {
		t.Fatalf("index %q does not contain %q", contents, want)
	}
}

func TestSanitizeVendorDirName(t *testing.T) {
	for input, want := range map[string]string{
		"TP-Link Technologies": "TP_Link_Technologies",
		"  Example / Vendor  ": "Example_Vendor",
		"":                     "",
	} {
		if got := SanitizeVendorDirName(input); got != want {
			t.Errorf("SanitizeVendorDirName(%q) = %q, want %q", input, got, want)
		}
	}
}
