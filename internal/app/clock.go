package app

import "time"

func clockItem() *menuItem {
	item := folder("Clock", iconClock)
	item.value = func() string { return time.Now().Format("15:04") }
	item.drawBody = drawClock
	return item
}

func drawClock(c *canvas, now time.Time) {
	center := func(y int, s string, color uint16) {
		c.text((c.w-textWidth(s))/2, y, s, color)
	}
	center(52, now.Format("Monday"), colTealDim)
	const scale = 3
	digits := now.Format("15:04:05")
	x := (c.w - scale*textWidth(digits)) / 2
	for _, r := range digits {
		for row, bits := range glyphFor(r) {
			for bit := 0; bit < glyphW; bit++ {
				if bits&(0x80>>bit) != 0 {
					c.fillRect(x+bit*scale, 82+row*scale, scale, scale, colTeal)
				}
			}
		}
		x += glyphW * scale
	}
	center(144, now.Format("02 January 2006"), colTeal)
	center(174, now.Format("UTC-07:00"), colTealDim)
}
