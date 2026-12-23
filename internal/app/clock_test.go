package app

import (
	"bytes"
	"testing"
	"time"
)

func TestClockNavigation(t *testing.T) {
	u, ctl := testUI(t)
	openFolder(t, u, "Clock")
	if u.drawBody == nil {
		t.Fatal("missing clock renderer")
	}
	u.render(newCanvas(lcdW, lcdH))
	u.handle(btnKey2)
	if u.drawBody != nil || u.title != "DIAGNOSTICS" {
		t.Fatal("clock covered diagnostics")
	}
	u.handle(btnKey2)
	if u.drawBody == nil || u.title != "Clock" {
		t.Fatal("clock was not restored")
	}
	u.handle(btnLeft)
	if u.title != "HOME" || u.drawBody != nil || u.items[u.sel].label != "Clock" {
		t.Fatal("lost menu selection")
	}
	if delta := time.Since(currentWebUICaptureStatus(ctl).DeviceTime); delta < 0 || delta > time.Second {
		t.Fatalf("unexpected device time age %v", delta)
	}
}

func TestClockMidnight(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 59, 59, 0, time.FixedZone("MSK", 10800))
	a, b := newCanvas(lcdW, lcdH), newCanvas(lcdW, lcdH)
	drawClock(a, now)
	drawClock(b, now.Add(time.Second))
	for _, y := range []int{52, 82, 144} {
		start, end := 2*lcdW*y, 2*lcdW*(y+48)
		if bytes.Equal(a.pix[start:end], b.pix[start:end]) {
			t.Errorf("unchanged clock region at %d", y)
		}
	}
}
