package app

import (
	"testing"
	"unsafe"
)

// _IOWR(type, nr, size) as defined by the kernel's asm-generic/ioctl.h.
func iowr(typ, nr, size uintptr) uintptr {
	return 3<<30 | size<<16 | typ<<8 | nr
}

// The ioctl numbers embed struct sizes; if either side drifts, every
// GPIO call fails with ENOTTY, so check both.
func TestGPIOIoctlNumbers(t *testing.T) {
	if got := unsafe.Sizeof(gpioHandleRequest{}); got != 364 {
		t.Errorf("sizeof gpioHandleRequest = %d, want 364", got)
	}
	if got := unsafe.Sizeof(gpioHandleData{}); got != 64 {
		t.Errorf("sizeof gpioHandleData = %d, want 64", got)
	}
	if got := iowr(0xB4, 0x03, 364); got != gpioGetLineHandleIoctl {
		t.Errorf("GET_LINEHANDLE = %#x, want %#x", uintptr(gpioGetLineHandleIoctl), got)
	}
	if got := iowr(0xB4, 0x08, 64); got != gpioGetLineValuesIoctl {
		t.Errorf("GET_LINE_VALUES = %#x, want %#x", uintptr(gpioGetLineValuesIoctl), got)
	}
	if got := iowr(0xB4, 0x09, 64); got != gpioSetLineValuesIoctl {
		t.Errorf("SET_LINE_VALUES = %#x, want %#x", uintptr(gpioSetLineValuesIoctl), got)
	}
}
