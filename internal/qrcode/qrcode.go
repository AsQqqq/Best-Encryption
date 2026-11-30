// Package qrcode renders vaults and shares as QR codes: PNG images for
// printing or sending, and text blocks for showing in a terminal.
package qrcode

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"

	"rsc.io/qr"
)

// MaxPayload is the largest text that still gives a QR code that phone
// cameras scan reliably. Typical vaults and shares are 500-700 characters.
const MaxPayload = 1800

// ErrTooLarge is returned when the text does not fit into a scannable code.
var ErrTooLarge = errors.New("too much data for a QR code (use the file or text instead)")

const (
	pngScale = 8 // pixels per module
	pngQuiet = 4 // quiet zone in modules (required by the QR standard)
	txtQuiet = 2 // smaller quiet zone for terminals to save width
)

func encode(text string, level qr.Level) (*qr.Code, error) {
	if len(text) > MaxPayload {
		return nil, ErrTooLarge
	}
	return qr.Encode(text, level)
}

// Fits reports whether text can be shown as a QR code.
func Fits(text string) bool {
	return len(text) <= MaxPayload
}

// PNG renders text as a black-on-white PNG image.
func PNG(text string) ([]byte, error) {
	code, err := encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	modules := code.Size + 2*pngQuiet
	img := image.NewGray(image.Rect(0, 0, modules*pngScale, modules*pngScale))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	black := color.Gray{Y: 0}
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if !code.Black(x, y) {
				continue
			}
			px, py := (x+pngQuiet)*pngScale, (y+pngQuiet)*pngScale
			for dy := 0; dy < pngScale; dy++ {
				for dx := 0; dx < pngScale; dx++ {
					img.SetGray(px+dx, py+dy, black)
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Terminal renders text as lines of half-block characters, two QR rows per
// text line. Light modules are drawn as blocks, so the code must be shown
// with a light foreground on a dark background (the caller sets colors).
func Terminal(text string) ([]string, error) {
	code, err := encode(text, qr.L)
	if err != nil {
		return nil, err
	}
	dim := code.Size + 2*txtQuiet
	light := func(x, y int) bool {
		x -= txtQuiet
		y -= txtQuiet
		if x < 0 || y < 0 || x >= code.Size || y >= code.Size {
			return true // quiet zone
		}
		return !code.Black(x, y)
	}
	lines := make([]string, 0, (dim+1)/2)
	for y := 0; y < dim; y += 2 {
		var sb strings.Builder
		for x := 0; x < dim; x++ {
			top := light(x, y)
			bottom := y+1 < dim && light(x, y+1)
			switch {
			case top && bottom:
				sb.WriteString("█")
			case top:
				sb.WriteString("▀")
			case bottom:
				sb.WriteString("▄")
			default:
				sb.WriteString(" ")
			}
		}
		lines = append(lines, sb.String())
	}
	return lines, nil
}
