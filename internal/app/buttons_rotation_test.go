package app

import "testing"

func TestRotateButtonMatchesScreenOrientation(t *testing.T) {
	cases := []struct {
		degrees  int
		physical button
		logical  button
	}{
		{0, btnUp, btnUp}, {0, btnRight, btnRight}, {0, btnDown, btnDown}, {0, btnLeft, btnLeft},
		{90, btnUp, btnLeft}, {90, btnRight, btnUp}, {90, btnDown, btnRight}, {90, btnLeft, btnDown},
		{180, btnUp, btnDown}, {180, btnRight, btnLeft}, {180, btnDown, btnUp}, {180, btnLeft, btnRight},
		{270, btnUp, btnRight}, {270, btnRight, btnDown}, {270, btnDown, btnLeft}, {270, btnLeft, btnUp},
	}
	for _, tc := range cases {
		if got := rotateButton(tc.physical, tc.degrees); got != tc.logical {
			t.Errorf("rotateButton(%s, %d) = %s, want %s", tc.physical, tc.degrees, got, tc.logical)
		}
	}
}

func TestRotateButtonLeavesKeysAndCenterPressUnchanged(t *testing.T) {
	for _, b := range []button{btnPress, btnKey1, btnKey2, btnKey3} {
		for _, degrees := range []int{0, 90, 180, 270} {
			if got := rotateButton(b, degrees); got != b {
				t.Errorf("rotateButton(%s, %d) = %s, want unchanged", b, degrees, got)
			}
		}
	}
}

func TestJoystickRepeatFollowsLogicalVerticalAxis(t *testing.T) {
	if repeats(rotateButton(btnLeft, 90)) != true {
		t.Fatal("physical LEFT should repeat as logical DOWN at 90 degrees")
	}
	if repeats(rotateButton(btnUp, 90)) {
		t.Fatal("physical UP should not repeat as logical LEFT at 90 degrees")
	}
	if repeats(rotateButton(btnRight, 270)) != true {
		t.Fatal("physical RIGHT should repeat as logical DOWN at 270 degrees")
	}
	if repeats(rotateButton(btnUp, 270)) {
		t.Fatal("physical UP should not repeat as logical RIGHT at 270 degrees")
	}
}
