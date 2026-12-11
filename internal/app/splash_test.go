package app

import (
	"bytes"
	"image"
	_ "image/jpeg"
	"testing"
)

func TestEmbeddedStartupSplashDecodesAndRenders(t *testing.T) {
	img, _, err := image.Decode(bytes.NewReader(startupSplashJPEG))
	if err != nil {
		t.Fatalf("decode embedded splash: %v", err)
	}
	if img.Bounds().Dx() == 0 || img.Bounds().Dy() == 0 {
		t.Fatalf("invalid splash bounds: %v", img.Bounds())
	}

	c := newCanvas(lcdW, lcdH)
	if err := drawStartupSplash(c); err != nil {
		t.Fatalf("render startup splash: %v", err)
	}
	litPixels := 0
	for i := 0; i < len(c.pix); i += 2 {
		if c.pix[i] != 0 || c.pix[i+1] != 0 {
			litPixels++
		}
	}
	if litPixels < 1000 {
		t.Fatalf("splash rendered only %d non-black pixels", litPixels)
	}
}
