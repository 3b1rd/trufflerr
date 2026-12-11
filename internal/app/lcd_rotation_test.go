package app

import "testing"

func TestFramebufferRotationRelativeToNativePanel(t *testing.T) {
	cases := []struct {
		setting int
		want    int
	}{
		{0, 90},
		{90, 180},
		{180, 270},
		{270, 0},
	}
	for _, tc := range cases {
		if got := framebufferRotation(tc.setting); got != tc.want {
			t.Errorf("framebufferRotation(%d) = %d, want %d", tc.setting, got, tc.want)
		}
	}
}

func TestRotateRGB565(t *testing.T) {
	src := []byte{
		0, 1, 0, 2,
		0, 3, 0, 4,
	}
	cases := []struct {
		degrees int
		want    []byte
	}{
		{0, []byte{0, 1, 0, 2, 0, 3, 0, 4}},
		{90, []byte{0, 3, 0, 1, 0, 4, 0, 2}},
		{180, []byte{0, 4, 0, 3, 0, 2, 0, 1}},
		{270, []byte{0, 2, 0, 4, 0, 1, 0, 3}},
	}
	for _, tc := range cases {
		dst := make([]byte, len(src))
		rotateRGB565(src, dst, 2, 2, tc.degrees)
		if len(dst) != len(tc.want) {
			t.Fatalf("rotation %d returned %d bytes, want %d", tc.degrees, len(dst), len(tc.want))
		}
		for i := range dst {
			if dst[i] != tc.want[i] {
				t.Errorf("rotation %d byte %d = %d, want %d; frame=%v", tc.degrees, i, dst[i], tc.want[i], dst)
				break
			}
		}
	}
}
