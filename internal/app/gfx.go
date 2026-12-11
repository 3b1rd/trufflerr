// gfx.go
//
// A tiny RGB565 framebuffer with just what the LCD UI needs: filled
// rectangles, 8x16 bitmap text (font_unifont.go) and 16x16 one-bit
// icons. Hardware-independent on purpose, so the UI can be rendered
// to a PNG in a test without a Pi (ui_test.go).
//
// Pixel format matches what the ST7789 wants on the wire: 16-bit
// RGB565, high byte first, so the buffer can be pushed over SPI as is.
package app

import "strings"

const (
	glyphW = 8
	glyphH = 16
	iconSz = 16
)

// rgb565 packs 8-bit channels into the panel's pixel format.
func rgb565(r, g, b uint8) uint16 {
	return uint16(r&0xF8)<<8 | uint16(g&0xFC)<<3 | uint16(b>>3)
}

// canvas is a w*h RGB565 framebuffer, 2 bytes per pixel, big endian.
type canvas struct {
	w, h int
	pix  []byte
}

func newCanvas(w, h int) *canvas {
	return &canvas{w: w, h: h, pix: make([]byte, w*h*2)}
}

func (c *canvas) set(x, y int, col uint16) {
	if x < 0 || y < 0 || x >= c.w || y >= c.h {
		return
	}
	i := (y*c.w + x) * 2
	c.pix[i] = byte(col >> 8)
	c.pix[i+1] = byte(col)
}

// fillRect fills the rectangle (x, y, w, h), clipped to the canvas.
func (c *canvas) fillRect(x, y, w, h int, col uint16) {
	x0, y0, x1, y1 := x, y, x+w, y+h
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > c.w {
		x1 = c.w
	}
	if y1 > c.h {
		y1 = c.h
	}
	if x0 >= x1 || y0 >= y1 {
		return
	}
	hi, lo := byte(col>>8), byte(col)
	// Build one row, then copy it down.
	first := (y0*c.w + x0) * 2
	n := (x1 - x0) * 2
	row := c.pix[first : first+n]
	for i := 0; i < n; i += 2 {
		row[i], row[i+1] = hi, lo
	}
	for y := y0 + 1; y < y1; y++ {
		off := (y*c.w + x0) * 2
		copy(c.pix[off:off+n], row)
	}
}

func (c *canvas) clear(col uint16) { c.fillRect(0, 0, c.w, c.h, col) }

// glyphFor returns the 8x16 bitmap for r, or '?' when the font has no
// such rune. Covers ASCII, Cyrillic and a few symbols (arrows, dot).
func glyphFor(r rune) *[16]byte {
	switch {
	case r >= 0x20 && r <= 0x7E:
		return &fontASCII[r-0x20]
	case r >= 0x410 && r <= 0x44F:
		return &fontCyrillic[r-0x410]
	}
	if g, ok := fontExtra[r]; ok {
		return &g
	}
	return &fontASCII['?'-0x20]
}

// textWidth is the width in pixels of s (the font is monospaced).
func textWidth(s string) int {
	n := 0
	for range s {
		n++
	}
	return n * glyphW
}

// text draws s with its top-left corner at (x, y) and returns the x
// just past the last glyph.
func (c *canvas) text(x, y int, s string, col uint16) int {
	for _, r := range s {
		g := glyphFor(r)
		for row := 0; row < glyphH; row++ {
			bits := g[row]
			if bits == 0 {
				continue
			}
			for bit := 0; bit < glyphW; bit++ {
				if bits&(0x80>>uint(bit)) != 0 {
					c.set(x+bit, y+row, col)
				}
			}
		}
		x += glyphW
	}
	return x
}

// textRight draws s so that its right edge is at xRight.
func (c *canvas) textRight(xRight, y int, s string, col uint16) {
	c.text(xRight-textWidth(s), y, s, col)
}

// rotateRGB565 rotates a square RGB565 framebuffer clockwise by 0, 90, 180,
// or 270 degrees. src and dst must have equal, correctly sized buffers.
func rotateRGB565(src, dst []byte, width, height, degrees int) {
	if len(src) != width*height*2 || len(dst) != len(src) {
		panic("rotateRGB565: invalid framebuffer size")
	}
	degrees = normalizeRotation(degrees)
	if degrees == 0 {
		copy(dst, src)
		return
	}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			var dx, dy int
			switch degrees {
			case 90:
				dx, dy = height-1-y, x
			case 180:
				dx, dy = width-1-x, height-1-y
			case 270:
				dx, dy = y, width-1-x
			}
			srcOffset := (y*width + x) * 2
			dstOffset := (dy*width + dx) * 2
			dst[dstOffset], dst[dstOffset+1] = src[srcOffset], src[srcOffset+1]
		}
	}
}

// icon is a 16x16 one-bit bitmap, one uint16 per row, bit 15 = left.
type icon [iconSz]uint16

// parseIcon builds an icon from 16 lines of 16 characters, '#' = on.
// It panics on malformed art: icons are compile-time constants, so a
// typo should fail loudly at start-up (and in the tests), not draw junk.
func parseIcon(art string) *icon {
	lines := strings.Fields(art)
	if len(lines) != iconSz {
		panic("icon: need exactly 16 rows")
	}
	var ic icon
	for y, ln := range lines {
		if len(ln) != iconSz {
			panic("icon: each row needs exactly 16 columns")
		}
		for x := 0; x < iconSz; x++ {
			if ln[x] == '#' {
				ic[y] |= 0x8000 >> uint(x)
			}
		}
	}
	return &ic
}

// icon draws ic at (x, y) in a single colour (the text colour).
func (c *canvas) icon(x, y int, ic *icon, col uint16) {
	for row := 0; row < iconSz; row++ {
		bits := ic[row]
		if bits == 0 {
			continue
		}
		for bit := 0; bit < iconSz; bit++ {
			if bits&(0x8000>>uint(bit)) != 0 {
				c.set(x+bit, y+row, col)
			}
		}
	}
}
