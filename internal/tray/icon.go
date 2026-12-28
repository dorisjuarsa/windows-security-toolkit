package tray

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
)

// generateIconPNG draws a crisp 32x32 Teal Security Shield icon in memory (zero external files).
func generateIconPNG() []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	teal := color.NRGBA{R: 15, G: 118, B: 110, A: 255}     // #0F766E
	darkTeal := color.NRGBA{R: 17, G: 94, B: 89, A: 255}   // #115E59
	white := color.NRGBA{R: 255, G: 255, B: 255, A: 255}
	accent := color.NRGBA{R: 45, G: 212, B: 191, A: 255}   // #2DD4BF

	setPx := func(x, y int, c color.NRGBA) {
		if x >= 0 && x < size && y >= 0 && y < size {
			img.SetNRGBA(x, y, c)
		}
	}

	// Draw shield silhouette
	for y := 3; y <= 28; y++ {
		var halfW int
		if y <= 14 {
			halfW = 12
		} else {
			// Taper gracefully toward bottom point at y=28
			halfW = 12 - ((y - 14) * 12 / 14)
		}
		if halfW < 1 {
			halfW = 1
		}
		for x := 16 - halfW; x <= 16+halfW-1; x++ {
			c := teal
			if x >= 16 {
				c = darkTeal
			}
			// Top rim highlight
			if y == 3 || y == 4 || x == 16-halfW || x == 16+halfW-1 {
				c = accent
			}
			setPx(x, y, c)
		}
	}

	// Draw bold white checkmark inside shield
	checkPts := [][2]int{
		{10, 15}, {11, 16}, {12, 17}, {13, 18}, {14, 19},
		{15, 18}, {16, 17}, {17, 16}, {18, 15}, {19, 14}, {20, 13}, {21, 12},
	}
	for _, pt := range checkPts {
		for dy := -1; dy <= 1; dy++ {
			for dx := 0; dx <= 1; dx++ {
				setPx(pt[0]+dx, pt[1]+dy, white)
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}
