//go:build windows

package clipboard

import "bestencryption/internal/securemem"

func write(data []byte) error {
	return securemem.ClipboardWrite(data)
}

func clearIfEqual(data []byte) error {
	_, err := securemem.ClipboardClearIfEqual(data)
	return err
}
