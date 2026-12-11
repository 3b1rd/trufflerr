package app

import (
	"bytes"
	_ "embed"
	"fmt"
	"image"
	_ "image/jpeg"
	"time"
)

//go:embed assets/splash.jpg
var startupSplashJPEG []byte

func drawStartupSplash(c *canvas) error {
	img, _, err := image.Decode(bytes.NewReader(startupSplashJPEG))
	if err != nil {
		return fmt.Errorf("decode splash image: %w", err)
	}
	bounds := img.Bounds()
	if bounds.Empty() {
		return fmt.Errorf("splash image is empty")
	}
	for y := 0; y < c.h; y++ {
		sy := bounds.Min.Y + y*bounds.Dy()/c.h
		for x := 0; x < c.w; x++ {
			sx := bounds.Min.X + x*bounds.Dx()/c.w
			r, g, b, _ := img.At(sx, sy).RGBA()
			c.set(x, y, rgb565(uint8(r>>8), uint8(g>>8), uint8(b>>8)))
		}
	}
	return nil
}

func showStartupSplash(panel *lcd, enabled bool) error {
	if enabled {
		if err := drawStartupSplash(panel.canvas); err != nil {
			return err
		}
		if err := panel.flush(); err != nil {
			return fmt.Errorf("draw splash image: %w", err)
		}
		time.Sleep(1500 * time.Millisecond)
	}
	panel.clear(rgb565(0, 0, 0))
	if err := panel.flush(); err != nil {
		return fmt.Errorf("clear splash screen: %w", err)
	}
	if enabled {
		time.Sleep(500 * time.Millisecond)
	}
	return nil
}
