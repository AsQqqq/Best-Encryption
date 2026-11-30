// Package securemem is the Go side of the native C++ layer (securemem.cpp).
//
// It provides buffers that live outside the Go heap, are locked in RAM when
// the OS allows it and are wiped before release, plus hidden terminal input
// that writes the secret straight into such a buffer.
//
// Note: this is defence in depth. Go libraries used for the cryptography
// (Argon2id, XChaCha20-Poly1305) keep their own internal copies of key
// material on the Go heap, which cannot be wiped from here.
package securemem

/*
#cgo CXXFLAGS: -std=c++17 -O2 -Wall -Wextra
#include "securemem.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

var (
	ErrAlloc    = errors.New("secure memory allocation failed")
	ErrInput    = errors.New("failed to read from the terminal")
	ErrTooLong  = errors.New("input is too long")
	ErrNoInput  = errors.New("no input")
	ErrEncoding = errors.New("input is not valid text")
)

// Buffer is a fixed-capacity byte buffer allocated by the native layer.
type Buffer struct {
	ptr      unsafe.Pointer
	capacity int
	length   int
	locked   bool
}

// New allocates a zeroed buffer of the given size. Its length equals size.
func New(size int) (*Buffer, error) {
	if size <= 0 {
		return nil, fmt.Errorf("secure buffer: invalid size %d", size)
	}
	var locked C.int
	ptr := C.sm_alloc(C.size_t(size), &locked)
	if ptr == nil {
		return nil, ErrAlloc
	}
	b := &Buffer{ptr: ptr, capacity: size, length: size, locked: locked != 0}
	runtime.SetFinalizer(b, (*Buffer).Destroy)
	return b, nil
}

// FromBytes copies src into a new secure buffer. The caller remains
// responsible for wiping src.
func FromBytes(src []byte) (*Buffer, error) {
	size := len(src)
	if size == 0 {
		size = 1
	}
	b, err := New(size)
	if err != nil {
		return nil, err
	}
	copy(b.Full(), src)
	b.SetLen(len(src))
	return b, nil
}

// Bytes returns the used part of the buffer. The slice is only valid until
// Destroy is called.
func (b *Buffer) Bytes() []byte {
	if b == nil || b.ptr == nil {
		return nil
	}
	return unsafe.Slice((*byte)(b.ptr), b.capacity)[:b.length:b.length]
}

// Full returns the whole buffer, ignoring the current length.
func (b *Buffer) Full() []byte {
	if b == nil || b.ptr == nil {
		return nil
	}
	return unsafe.Slice((*byte)(b.ptr), b.capacity)
}

// Len returns the number of used bytes.
func (b *Buffer) Len() int {
	if b == nil || b.ptr == nil {
		return 0
	}
	return b.length
}

// SetLen changes the number of used bytes.
func (b *Buffer) SetLen(n int) {
	if n < 0 || n > b.capacity {
		panic("securemem: length out of range")
	}
	b.length = n
}

// Locked reports whether the memory is locked in RAM (not swappable).
func (b *Buffer) Locked() bool {
	return b != nil && b.locked
}

// Destroy wipes and releases the buffer. It is safe to call more than once.
func (b *Buffer) Destroy() {
	if b == nil || b.ptr == nil {
		return
	}
	C.sm_free(b.ptr, C.size_t(b.capacity))
	b.ptr = nil
	b.length = 0
	runtime.SetFinalizer(b, nil)
}

// Wipe zeroes a regular Go byte slice using the native wiper.
func Wipe(b []byte) {
	if len(b) == 0 {
		return
	}
	C.sm_wipe(unsafe.Pointer(&b[0]), C.size_t(len(b)))
}

// HardenProcess disables core dumps (macOS/Linux) or crash dialogs (Windows).
func HardenProcess() error {
	if C.sm_harden_process() != C.SM_OK {
		return errors.New("could not disable core dumps")
	}
	return nil
}

// ReadSecret reads one hidden line from the terminal (at most maxLen bytes
// of UTF-8) directly into a secure buffer. With masked set, a '*' is shown
// for every typed character and Backspace / Ctrl+U work as usual.
func ReadSecret(maxLen int, masked bool) (*Buffer, error) {
	b, err := New(maxLen)
	if err != nil {
		return nil, err
	}
	var mask C.int
	if masked {
		mask = 1
	}
	var n C.size_t
	rc := C.sm_read_secret((*C.uchar)(b.ptr), C.size_t(b.capacity), &n, mask)
	switch rc {
	case C.SM_OK:
		b.SetLen(int(n))
		return b, nil
	case C.SM_ERR_EOF:
		err = ErrNoInput
	case C.SM_ERR_TOO_LONG:
		err = ErrTooLong
	case C.SM_ERR_ENCODING:
		err = ErrEncoding
	default:
		err = ErrInput
	}
	b.Destroy()
	return nil, err
}

// EnableVirtualTerminal turns on ANSI escape sequence support for the
// console (needed on Windows) and reports whether it is available.
func EnableVirtualTerminal() bool {
	return C.sm_enable_vt() == 1
}

// ErrUnsupported is returned by native functions not available on this OS.
var ErrUnsupported = errors.New("not supported on this system")

// ClipboardWrite puts UTF-8 text on the Windows clipboard, excluded from
// clipboard history and cloud sync. Other systems return ErrUnsupported.
func ClipboardWrite(data []byte) error {
	var ptr *C.uchar
	if len(data) > 0 {
		ptr = (*C.uchar)(unsafe.Pointer(&data[0]))
	}
	switch C.sm_clipboard_write(ptr, C.size_t(len(data))) {
	case C.SM_OK:
		return nil
	case C.SM_ERR_UNSUPPORTED:
		return ErrUnsupported
	case C.SM_ERR_ENCODING:
		return ErrEncoding
	default:
		return errors.New("could not access the clipboard")
	}
}

// ClipboardClearIfEqual empties the Windows clipboard if it still holds
// exactly data. It reports whether the clipboard was cleared.
func ClipboardClearIfEqual(data []byte) (bool, error) {
	var ptr *C.uchar
	if len(data) > 0 {
		ptr = (*C.uchar)(unsafe.Pointer(&data[0]))
	}
	switch rc := C.sm_clipboard_clear_if_equal(ptr, C.size_t(len(data))); {
	case rc == 1:
		return true, nil
	case rc == 0:
		return false, nil
	case rc == C.SM_ERR_UNSUPPORTED:
		return false, ErrUnsupported
	default:
		return false, errors.New("could not access the clipboard")
	}
}

// RestoreTerminal re-enables terminal echo if a hidden read was interrupted.
func RestoreTerminal() {
	C.sm_restore_terminal()
}
