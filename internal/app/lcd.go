// lcd.go
//
// Driver for the 240x240 ST7789 panel on the Waveshare 1.3inch LCD
// HAT, talking to /dev/spidev0.0 and the GPIO chardev directly (no
// cgo, no third-party modules).
//
// HAT wiring (BCM numbers):
//
//	SPI0 MOSI/SCLK/CE0 -> panel data/clock/CS (CS is the hardware CE0)
//	GPIO25 DC   (0 = command byte, 1 = data)
//	GPIO27 RST
//	GPIO24 BL   (backlight)
//
// SPI must be enabled (`sudo raspi-config` -> Interfaces -> SPI, or
// dtparam=spi=on in /boot/firmware/config.txt) so /dev/spidev0.0
// exists.
//
// Frames are pushed as RGB565. To keep the Pi Zero's single core
// free, flush() compares the framebuffer with the previous frame and
// only sends the band of rows that changed (a 500 ms status refresh
// touches ~24 rows instead of all 240).
//
// The panel stays at the Waveshare HAT's known-good native MADCTL mapping.
// Appearance rotations are applied to the RGB565 framebuffer in software,
// giving consistent 0/90/180/270-degree output and matching joystick input
// transforms without relying on panel-revision-specific MADCTL combinations.
package app

import (
	"bytes"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	lcdW = 240
	lcdH = 240

	spiDevicePath = "/dev/spidev0.0"
	// 32 MHz is what the Pi's SPI divider rounds to near the panel's
	// 40 MHz rating; lower it (e.g. 16_000_000) if you see noise.
	spiSpeedHz = 32_000_000
	// spidev's default per-write limit (module parameter bufsiz).
	spiChunk = 4096

	lcdBrightnessMin = 10
	lcdBrightnessMax = 100
	gpioLCDDC        = 25
	gpioLCDRST       = 27
	gpioLCDBL        = 24

	lcdMADCTL         = 0x10 // known-good native Waveshare HAT orientation
	lcdNativeRotation = 270
)

// spidev ioctls: _IOW('k', 1|3|4, u8|u8|u32).
const (
	spiIocWrMode        = 0x40016B01
	spiIocWrBitsPerWord = 0x40016B03
	spiIocWrMaxSpeedHz  = 0x40046B04
)

type spiDev struct{ fd int }

func openSPI(path string, hz uint32) (*spiDev, error) {
	fd, err := unix.Open(path, unix.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	mode, bits, speed := uint8(0), uint8(8), hz
	if err := ioctlPtr(fd, spiIocWrMode, ptr(&mode)); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("spi mode: %w", err)
	}
	if err := ioctlPtr(fd, spiIocWrBitsPerWord, ptr(&bits)); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("spi bits: %w", err)
	}
	if err := ioctlPtr(fd, spiIocWrMaxSpeedHz, ptr(&speed)); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("spi speed: %w", err)
	}
	return &spiDev{fd: fd}, nil
}

// write sends p, split into spidev-sized chunks.
func (s *spiDev) write(p []byte) error {
	for len(p) > 0 {
		n := len(p)
		if n > spiChunk {
			n = spiChunk
		}
		w, err := unix.Write(s.fd, p[:n])
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		p = p[w:]
	}
	return nil
}

func (s *spiDev) Close() error { return unix.Close(s.fd) }

// lcd is the panel plus its framebuffer. Draw into lcd.canvas, then
// call flush().
type lcd struct {
	*canvas
	spi      *spiDev
	out      *gpioLines // DC and RST
	pwm      *backlightPWM
	pinMu    sync.Mutex
	vals     [2]uint8
	prev     []byte // last rotated frame sent, for diffing
	rotated  []byte // reusable software-rotated frame
	rotation int    // logical orientation selected by the user
}

const (
	pinDC = iota
	pinRST
)

func newLCD(chip *gpioChip) (*lcd, error) {
	spi, err := openSPI(spiDevicePath, spiSpeedHz)
	if err != nil {
		return nil, fmt.Errorf("%s: %w (enable SPI in raspi-config)", spiDevicePath, err)
	}
	l := &lcd{canvas: newCanvas(lcdW, lcdH), spi: spi, rotation: lcdNativeRotation}
	l.vals = [2]uint8{0, 1} // DC low, RST released
	l.out, err = chip.requestOutputs(
		[]uint32{gpioLCDDC, gpioLCDRST}, l.vals[:], "trufflerr-lcd")
	if err != nil {
		spi.Close()
		return nil, err
	}
	l.pwm, err = openBacklightPWM()
	if err != nil {
		l.out.Close()
		spi.Close()
		return nil, err
	}
	if err := l.init(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *lcd) setPin(pin int, v uint8) error {
	l.pinMu.Lock()
	defer l.pinMu.Unlock()
	l.vals[pin] = v
	return l.out.set(l.vals[:])
}

// SetRotation applies a logical screen rotation in software. The HAT's
// controller remains at the panel's known-good native mapping; this ensures
// all four orientations use identical row/column addressing and partial
// refresh behavior.
func (l *lcd) SetRotation(degrees int) error {
	degrees = normalizeRotation(degrees)
	if l.rotation == degrees {
		return nil
	}
	l.rotation = degrees
	l.prev = nil
	return l.flush()
}

// framebufferRotation returns the transform required to make the physical
// display match the requested absolute orientation, compensating for the
// HAT's native 270-degree scan mapping.
func framebufferRotation(degrees int) int {
	return (normalizeRotation(degrees) - lcdNativeRotation + 360) % 360
}

func (l *lcd) cmd(c byte, data ...byte) error {
	if err := l.setPin(pinDC, 0); err != nil {
		return err
	}
	if err := l.spi.write([]byte{c}); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if err := l.setPin(pinDC, 1); err != nil {
		return err
	}
	return l.spi.write(data)
}

// init resets the panel and runs the Waveshare 1.3" ST7789 sequence.
func (l *lcd) init() error {
	for _, step := range []struct {
		v uint8
		d time.Duration
	}{{1, 10}, {0, 10}, {1, 120}} {
		if err := l.setPin(pinRST, step.v); err != nil {
			return err
		}
		time.Sleep(step.d * time.Millisecond)
	}
	seq := []struct {
		c byte
		d []byte
	}{
		{0x36, []byte{lcdMADCTL}},                    // memory access control
		{0x3A, []byte{0x05}},                         // 16 bit/pixel
		{0xB2, []byte{0x0C, 0x0C, 0x00, 0x33, 0x33}}, // porch
		{0xB7, []byte{0x35}},                         // gate control
		{0xBB, []byte{0x19}},                         // VCOM
		{0xC0, []byte{0x2C}},                         // LCM control
		{0xC2, []byte{0x01}},                         // VDV/VRH enable
		{0xC3, []byte{0x12}},                         // VRH
		{0xC4, []byte{0x20}},                         // VDV
		{0xC6, []byte{0x0F}},                         // frame rate
		{0xD0, []byte{0xA4, 0xA1}},                   // power control
		{0xE0, []byte{0xD0, 0x04, 0x0D, 0x11, 0x13, 0x2B, 0x3F, 0x54, 0x4C, 0x18, 0x0D, 0x0B, 0x1F, 0x23}}, // gamma +
		{0xE1, []byte{0xD0, 0x04, 0x0C, 0x11, 0x13, 0x2C, 0x3F, 0x44, 0x51, 0x2F, 0x1F, 0x1F, 0x20, 0x23}}, // gamma -
		{0x21, nil}, // display inversion on (this panel needs it)
		{0x11, nil}, // sleep out
	}
	for _, s := range seq {
		if err := l.cmd(s.c, s.d...); err != nil {
			return fmt.Errorf("lcd init cmd %#x: %w", s.c, err)
		}
	}
	time.Sleep(120 * time.Millisecond)
	l.clear(0)
	l.prev = nil // force a full first flush
	if err := l.flush(); err != nil {
		return err
	}
	return l.cmd(0x29) // display on
}

// flush sends the rows that differ from the last frame. Rotation is applied
// before diffing so the transmitted frame and the previous-frame cache share
// the same physical pixel layout.
func (l *lcd) flush() error {
	frame := l.pix
	rotation := framebufferRotation(l.rotation)
	if rotation != 0 {
		if l.rotated == nil || len(l.rotated) != len(l.pix) {
			l.rotated = make([]byte, len(l.pix))
		}
		rotateRGB565(l.pix, l.rotated, lcdW, lcdH, rotation)
		frame = l.rotated
	}

	stride := lcdW * 2
	y0, y1 := 0, lcdH-1
	if l.prev != nil {
		y0 = -1
		for y := 0; y < lcdH; y++ {
			if !bytes.Equal(frame[y*stride:(y+1)*stride], l.prev[y*stride:(y+1)*stride]) {
				if y0 < 0 {
					y0 = y
				}
				y1 = y
			}
		}
		if y0 < 0 {
			return nil // nothing changed
		}
	}
	if err := l.cmd(0x2A, 0, 0, byte((lcdW-1)>>8), byte(lcdW-1)); err != nil {
		return err
	}
	if err := l.cmd(0x2B, byte(y0>>8), byte(y0), byte(y1>>8), byte(y1)); err != nil {
		return err
	}
	if err := l.cmd(0x2C); err != nil {
		return err
	}
	if err := l.setPin(pinDC, 1); err != nil {
		return err
	}
	if err := l.spi.write(frame[y0*stride : (y1+1)*stride]); err != nil {
		return err
	}
	if l.prev == nil {
		l.prev = make([]byte, len(frame))
	}
	copy(l.prev[y0*stride:(y1+1)*stride], frame[y0*stride:(y1+1)*stride])
	return nil
}

// backlight switches the backlight on or off.
func (l *lcd) backlight(on bool) error {
	percent := 0
	if on {
		percent = lcdBrightnessMax
	}
	return l.pwm.setPercent(percent)
}

func (l *lcd) SetBrightness(percent int) error {
	percent = normalizeBrightness(percent)
	return l.pwm.setPercent(percent)
}

func (l *lcd) Close() error {
	backlightErr := l.pwm.Close()
	outErr := l.out.Close()
	spiErr := l.spi.Close()
	if backlightErr != nil {
		return backlightErr
	}
	if outErr != nil {
		return outErr
	}
	return spiErr
}
