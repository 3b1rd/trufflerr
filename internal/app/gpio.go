// gpio.go
//
// Minimal GPIO access through the Linux GPIO character device
// (/dev/gpiochipN, uAPI v1). Pure Go, no cgo, no extra modules —
// same policy as ring.go: raw ioctls through golang.org/x/sys/unix.
//
// Why the chardev and not /sys/class/gpio: the sysfs interface is
// deprecated and on kernels >= 6.6 its numbers are shifted by the
// chip base (512 + n on a Pi), which breaks every hard-coded pin.
// The chardev addresses lines by their offset on the chip, i.e. by
// the BCM GPIO number on a Pi Zero (/dev/gpiochip0).
//
// uAPI v1 is deprecated upstream in favour of v2 but is still present
// in every current kernel, and is what runs on Raspberry Pi OS.
// Pull-up bias in v1 needs kernel >= 5.5; requestInputPullUp falls
// back to a plain input if the kernel rejects the flag.
package app

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// _IOWR(0xB4, 0x03/0x08/0x09, ...). The numbers encode the struct
	// sizes below (364 and 64 bytes); gpio_test.go asserts them.
	gpioGetLineHandleIoctl = 0xC16CB403
	gpioGetLineValuesIoctl = 0xC040B408
	gpioSetLineValuesIoctl = 0xC040B409

	gpioHandleRequestInput      = 1 << 0
	gpioHandleRequestOutput     = 1 << 1
	gpioHandleRequestBiasPullUp = 1 << 5

	gpioHandlesMax = 64
)

// struct gpiohandle_request (include/uapi/linux/gpio.h).
type gpioHandleRequest struct {
	LineOffsets   [gpioHandlesMax]uint32
	Flags         uint32
	DefaultValues [gpioHandlesMax]uint8
	ConsumerLabel [32]byte
	Lines         uint32
	Fd            int32
}

// struct gpiohandle_data.
type gpioHandleData struct {
	Values [gpioHandlesMax]uint8
}

// ioctlPtr issues an ioctl whose argument is a pointer to a struct.
func ioctlPtr(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// ptr is shorthand for unsafe.Pointer(p) when passing structs to ioctls.
func ptr[T any](p *T) unsafe.Pointer { return unsafe.Pointer(p) }

// gpioChip is an open /dev/gpiochipN.
type gpioChip struct {
	f *os.File
}

func openGPIOChip(path string) (*gpioChip, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &gpioChip{f: f}, nil
}

func (c *gpioChip) Close() error { return c.f.Close() }

// gpioLines is a set of lines requested together; get/set act on all
// of them in one ioctl. Values are in the order of the offsets passed
// to request.
type gpioLines struct {
	fd int
	n  int
}

func (c *gpioChip) request(offsets []uint32, flags uint32, defaults []uint8, label string) (*gpioLines, error) {
	if len(offsets) == 0 || len(offsets) > gpioHandlesMax {
		return nil, fmt.Errorf("gpio: bad line count %d", len(offsets))
	}
	var req gpioHandleRequest
	copy(req.LineOffsets[:], offsets)
	req.Flags = flags
	copy(req.DefaultValues[:], defaults)
	copy(req.ConsumerLabel[:], label)
	req.Lines = uint32(len(offsets))
	if err := ioctlPtr(int(c.f.Fd()), gpioGetLineHandleIoctl, ptr(&req)); err != nil {
		return nil, fmt.Errorf("gpio: request lines %v: %w", offsets, err)
	}
	return &gpioLines{fd: int(req.Fd), n: len(offsets)}, nil
}

// requestOutputs claims lines as outputs with initial values.
func (c *gpioChip) requestOutputs(offsets []uint32, initial []uint8, label string) (*gpioLines, error) {
	return c.request(offsets, gpioHandleRequestOutput, initial, label)
}

// requestInputPullUp claims lines as inputs with the SoC pull-up on.
func (c *gpioChip) requestInputPullUp(offsets []uint32, label string) (*gpioLines, error) {
	l, err := c.request(offsets, gpioHandleRequestInput|gpioHandleRequestBiasPullUp, nil, label)
	if err == nil {
		return l, nil
	}
	// Kernel < 5.5 has no bias flags: plain input (the HAT's switches
	// then rely on whatever pull the board provides).
	return c.request(offsets, gpioHandleRequestInput, nil, label)
}

// get reads all lines. Index i corresponds to offsets[i].
func (l *gpioLines) get() ([]uint8, error) {
	var data gpioHandleData
	if err := ioctlPtr(l.fd, gpioGetLineValuesIoctl, ptr(&data)); err != nil {
		return nil, err
	}
	return data.Values[:l.n], nil
}

// set drives all output lines (len(values) must equal the line count).
func (l *gpioLines) set(values []uint8) error {
	var data gpioHandleData
	copy(data.Values[:], values)
	return ioctlPtr(l.fd, gpioSetLineValuesIoctl, ptr(&data))
}

func (l *gpioLines) Close() error { return unix.Close(l.fd) }
