// buttons.go
//
// Waveshare 1.3inch LCD HAT inputs: a 5-way joystick and three keys,
// all active-low switches to ground (BCM numbers):
//
//	UP 6, DOWN 19, LEFT 5, RIGHT 26, PRESS 13, KEY1 21, KEY2 20, KEY3 16
//
// All eight lines are claimed in one request and sampled with a single
// ioctl every pollInterval. A press is accepted once two consecutive
// samples agree (debounce), and UP/DOWN auto-repeat
// while held so scrolling a long list does not need 20 clicks.
//
// Polling instead of edge interrupts keeps this ~40 lines and
// dependency-free; at 10 ms it costs well under 1% of a Pi Zero core.
package app

import (
	"fmt"
	"time"
)

type button int

const (
	btnUp button = iota
	btnDown
	btnLeft
	btnRight
	btnPress
	btnKey1
	btnKey2
	btnKey3
	numButtons
)

func (b button) String() string {
	return [...]string{"UP", "DOWN", "LEFT", "RIGHT", "PRESS", "KEY1", "KEY2", "KEY3"}[b]
}

// buttonPins[i] is the BCM line of button i.
var buttonPins = [numButtons]uint32{6, 19, 5, 26, 13, 21, 20, 16}

const (
	pollInterval = 10 * time.Millisecond
	repeatDelay  = 400 * time.Millisecond
	repeatEvery  = 110 * time.Millisecond
)

// Only vertical navigation auto-repeats. LEFT/RIGHT can act as BACK/OK,
// including confirming destructive actions, so repeating them while held
// would be surprising and unsafe.
func repeats(b button) bool { return b == btnUp || b == btnDown }

// watchButtons polls the HAT and sends one event per press (plus
// repeats for UP/DOWN) until stop is closed.
func watchButtons(chip *gpioChip, events chan<- button, stop <-chan struct{}, rotation func() int) error {
	_, err := watchButtonsAsync(chip, events, stop, rotation)
	return err
}

func watchButtonsAsync(chip *gpioChip, events chan<- button, stop <-chan struct{}, rotation func() int) (<-chan struct{}, error) {
	lines, err := chip.requestInputPullUp(buttonPins[:], "trufflerr-keys")
	if err != nil {
		return nil, fmt.Errorf("buttons: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer lines.Close()
		var (
			raw      [numButtons]bool // previous raw sample
			pressed  [numButtons]bool // debounced state
			nextRept [numButtons]time.Time
		)
		tick := time.NewTicker(pollInterval)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			vals, err := lines.get()
			if err != nil {
				time.Sleep(time.Second)
				continue
			}
			now := time.Now()
			for i := button(0); i < numButtons; i++ {
				down := vals[i] == 0
				logical := buttonForRotation(i, rotation)
				if down != raw[i] {
					raw[i] = down // changed: wait for the next sample to confirm
					continue
				}
				if down && !pressed[i] {
					pressed[i] = true
					nextRept[i] = now.Add(repeatDelay)
					emit(events, logical)
				} else if down && pressed[i] && repeats(logical) && now.After(nextRept[i]) {
					nextRept[i] = now.Add(repeatEvery)
					emit(events, logical)
				} else if !down && pressed[i] {
					pressed[i] = false
				}
			}
		}
	}()
	return done, nil
}

// buttonForRotation rotates directional joystick events to match the current
// screen orientation. Dedicated keys and the center press are not transformed.
func buttonForRotation(b button, rotation func() int) button {
	if rotation == nil {
		return b
	}
	return rotateButton(b, rotation())
}

// rotateButton maps a physical joystick direction to the corresponding
// logical direction on a clockwise-rotated display.
func rotateButton(b button, degrees int) button {
	degrees = normalizeRotation(degrees)
	switch degrees {
	case 90:
		switch b {
		case btnUp:
			return btnLeft
		case btnRight:
			return btnUp
		case btnDown:
			return btnRight
		case btnLeft:
			return btnDown
		}
	case 180:
		switch b {
		case btnUp:
			return btnDown
		case btnRight:
			return btnLeft
		case btnDown:
			return btnUp
		case btnLeft:
			return btnRight
		}
	case 270:
		switch b {
		case btnUp:
			return btnRight
		case btnRight:
			return btnDown
		case btnDown:
			return btnLeft
		case btnLeft:
			return btnUp
		}
	}
	return b
}

// emit never blocks the poller: if the UI is busy the event is dropped.
func emit(ch chan<- button, b button) {
	select {
	case ch <- b:
	default:
	}
}
