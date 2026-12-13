package app

// Theme choices are intentionally limited to colors. There are no layout,
// density, timestamp or compact-mode preferences in this release.
var themeNames = []string{"Teal", "Green", "Amber", "Blue"}

type lcdPalette struct {
	bg, accent, muted, selected, header uint16
}

var palettes = map[string]lcdPalette{
	"Teal": {
		bg: rgb565(0, 0, 0), accent: rgb565(0, 210, 196), muted: rgb565(0, 140, 132),
		selected: rgb565(0, 52, 52), header: rgb565(0, 30, 30),
	},
	"Green": {
		bg: rgb565(0, 0, 0), accent: rgb565(80, 230, 105), muted: rgb565(35, 145, 65),
		selected: rgb565(0, 48, 16), header: rgb565(0, 28, 8),
	},
	"Amber": {
		bg: rgb565(0, 0, 0), accent: rgb565(255, 190, 55), muted: rgb565(170, 115, 20),
		selected: rgb565(55, 34, 0), header: rgb565(32, 20, 0),
	},
	"Blue": {
		bg: rgb565(0, 0, 0), accent: rgb565(85, 165, 255), muted: rgb565(40, 105, 175),
		selected: rgb565(0, 28, 58), header: rgb565(0, 15, 35),
	},
}

func validTheme(name string) bool {
	_, ok := palettes[name]
	return ok
}

func applyTheme(name string) {
	applyAppearance(name, false, false)
}

func applyAppearance(name string, inverted, monochrome bool) {
	palette, ok := palettes[name]
	if !ok {
		palette = palettes["Teal"]
	}

	colBG = palette.bg
	colTeal = palette.accent
	colTealDim = palette.muted
	colSel = palette.selected
	colHeader = palette.header

	if monochrome {
		colTeal = rgb565(255, 255, 255)
		colTealDim = rgb565(255, 255, 255)
		colSel = rgb565(24, 24, 24)
		colHeader = rgb565(12, 12, 12)
	}

	if inverted {
		colBG = ^colBG
		colTeal = ^colTeal
		colTealDim = ^colTealDim
		colSel = ^colSel
		colHeader = ^colHeader
	}
}

// applyInitialTheme makes the saved palette available to every LCD screen,
// including startup screens rendered before the main UI controller exists.
func applyInitialTheme(name string) {
	applyInitialAppearance(name, false, false)
}

func applyInitialAppearance(name string, inverted, monochrome bool) {
	if !validTheme(name) {
		name = "Teal"
	}
	applyAppearance(name, inverted, monochrome)
}
