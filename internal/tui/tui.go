// Package tui is a tiny dependency-free terminal UI: colors, boxes, an
// arrow-key menu, a spinner and a strength meter.
//
// It works on macOS, Linux and Windows 10+ (ANSI support on the Windows
// console is switched on by the native layer before the UI is created).
// All glyphs are taken from the classic CP437 set, so they render in every
// default console font, including the legacy Windows console.
//
// When colors/ANSI are unavailable (NO_COLOR, TERM=dumb, redirected output,
// very old Windows console) every widget degrades to plain text and the menu
// falls back to typing a number.
package tui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// ErrCancelled is returned when the user leaves a menu with q / Esc / Ctrl+C.
var ErrCancelled = errors.New("cancelled")

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiCyan    = "\x1b[36m"
	ansiHideCur = "\x1b[?25l"
	ansiShowCur = "\x1b[?25h"
	ansiClearLn = "\r\x1b[2K"

	boxWidth = 56
)

// UI renders widgets to out (normally stderr) and reads keys from in.
type UI struct {
	in    *bufio.Reader
	out   io.Writer
	inFd  int
	color bool // ANSI colors and cursor control are available
	keys  bool // raw-mode key reading is available
}

// New creates a UI. ansiOK tells whether the console accepts ANSI sequences.
func New(in *bufio.Reader, inFile, outFile *os.File, ansiOK bool) *UI {
	inTerm := term.IsTerminal(int(inFile.Fd()))
	outTerm := term.IsTerminal(int(outFile.Fd()))
	color := ansiOK && outTerm && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	return &UI{
		in:    in,
		out:   outFile,
		inFd:  int(inFile.Fd()),
		color: color,
		keys:  color && inTerm,
	}
}

// Colors reports whether ANSI styling is active.
func (u *UI) Colors() bool { return u.color }

// ---------------------------------------------------------------------------
// Styling
// ---------------------------------------------------------------------------

func (u *UI) paint(code, s string) string {
	if !u.color || s == "" {
		return s
	}
	return code + s + ansiReset
}

func (u *UI) Bold(s string) string   { return u.paint(ansiBold, s) }
func (u *UI) Dim(s string) string    { return u.paint(ansiDim, s) }
func (u *UI) Accent(s string) string { return u.paint(ansiCyan, s) }
func (u *UI) Good(s string) string   { return u.paint(ansiGreen, s) }
func (u *UI) Bad(s string) string    { return u.paint(ansiRed, s) }
func (u *UI) Warning(s string) string {
	return u.paint(ansiYellow, s)
}

// ---------------------------------------------------------------------------
// Output widgets
// ---------------------------------------------------------------------------

// Println writes one line.
func (u *UI) Println(a ...any) { fmt.Fprintln(u.out, a...) }

// Clear wipes the screen and the scrollback buffer (so decrypted secrets do
// not stay visible after returning to the menu).
func (u *UI) Clear() {
	if u.color {
		fmt.Fprint(u.out, "\x1b[H\x1b[2J\x1b[3J")
		return
	}
	fmt.Fprint(u.out, "\n\n")
}

// Banner draws the application header.
func (u *UI) Banner(title, subtitle string) {
	inner := boxWidth - 4
	top := "┌" + strings.Repeat("─", boxWidth-2) + "┐"
	bottom := "└" + strings.Repeat("─", boxWidth-2) + "┘"
	fmt.Fprintln(u.out, u.Accent(top))
	fmt.Fprintln(u.out, u.Accent("│ ")+u.Bold(pad(title, inner))+u.Accent(" │"))
	fmt.Fprintln(u.out, u.Accent("│ ")+u.Dim(pad(subtitle, inner))+u.Accent(" │"))
	fmt.Fprintln(u.out, u.Accent(bottom))
}

// Title prints a section title with an underline.
func (u *UI) Title(s string) {
	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, " "+u.Bold(s))
	fmt.Fprintln(u.out, " "+u.Accent(strings.Repeat("─", utf8.RuneCountInString(s))))
}

// Step prints a numbered step header, e.g. "[1/3] Your text".
func (u *UI) Step(n, total int, s string) {
	fmt.Fprintln(u.out)
	fmt.Fprintf(u.out, " %s %s\n", u.Accent(fmt.Sprintf("[%d/%d]", n, total)), u.Bold(s))
}

// Hint prints a dimmed helper line.
func (u *UI) Hint(s string) { fmt.Fprintln(u.out, "   "+u.Dim(s)) }

// Info prints a neutral message.
func (u *UI) Info(s string) { fmt.Fprintln(u.out, " "+u.Accent("»")+" "+s) }

// Success prints a positive message.
func (u *UI) Success(s string) { fmt.Fprintln(u.out, " "+u.Good("√")+" "+s) }

// Warn prints a warning.
func (u *UI) Warn(s string) { fmt.Fprintln(u.out, " "+u.Warning("! "+s)) }

// Error prints an error.
func (u *UI) Error(s string) { fmt.Fprintln(u.out, " "+u.Bad("× "+s)) }

// Prompt prints an input prompt without a newline.
func (u *UI) Prompt(s string) { fmt.Fprint(u.out, "   "+u.Accent("►")+" "+s) }

// QR prints QR code lines (from qrcode.Terminal). Light modules are drawn as
// blocks, so colors are forced to white on black whatever the terminal theme.
func (u *UI) QR(lines []string) {
	for _, l := range lines {
		if u.color {
			fmt.Fprintln(u.out, "  \x1b[97;40m"+l+ansiReset)
		} else {
			fmt.Fprintln(u.out, "  "+l)
		}
	}
}

// Rule prints a horizontal separator, optionally with a label.
func (u *UI) Rule(label string) {
	if label == "" {
		fmt.Fprintln(u.out, u.Dim(strings.Repeat("─", boxWidth)))
		return
	}
	rest := boxWidth - utf8.RuneCountInString(label) - 4
	if rest < 2 {
		rest = 2
	}
	fmt.Fprintln(u.out, u.Dim("── ")+u.Bold(label)+" "+u.Dim(strings.Repeat("─", rest)))
}

// Meter draws a 4-level bar such as "█████░░░░░░░░░░ fair".
func (u *UI) Meter(label string, level int, verdict string) {
	if level < 0 {
		level = 0
	}
	if level > 4 {
		level = 4
	}
	const cells = 20
	filled := level * cells / 4
	if level > 0 && filled == 0 {
		filled = 1
	}
	bar := strings.Repeat("█", filled)
	empty := strings.Repeat("░", cells-filled)
	var paint func(string) string
	switch {
	case level <= 1:
		paint = u.Bad
	case level == 2:
		paint = u.Warning
	default:
		paint = u.Good
	}
	fmt.Fprintf(u.out, "   %s %s%s %s\n", u.Dim(label), paint(bar), u.Dim(empty), paint(verdict))
}

// ---------------------------------------------------------------------------
// Spinner
// ---------------------------------------------------------------------------

// Spinner shows activity during long operations (key derivation).
type Spinner struct {
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// Spin starts a spinner with the given message. Call Stop when finished.
func (u *UI) Spin(msg string) *Spinner {
	s := &Spinner{stop: make(chan struct{}), done: make(chan struct{})}
	if !u.color {
		fmt.Fprintf(u.out, "   %s...\n", msg)
		close(s.done)
		return s
	}
	go func() {
		defer close(s.done)
		frames := []string{"|", "/", "-", "\\"}
		start := time.Now()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		rawMu.Lock()
		cursorCtrl = true
		rawMu.Unlock()
		fmt.Fprint(u.out, ansiHideCur)
		for i := 0; ; i++ {
			elapsed := time.Since(start).Truncate(100 * time.Millisecond).Seconds()
			fmt.Fprintf(u.out, "%s   %s %s %s", ansiClearLn,
				u.Accent(frames[i%len(frames)]), msg, u.Dim(fmt.Sprintf("%.1fs", elapsed)))
			select {
			case <-s.stop:
				fmt.Fprint(u.out, ansiClearLn+ansiShowCur)
				return
			case <-ticker.C:
			}
		}
	}()
	return s
}

// Stop halts the spinner and erases its line.
func (s *Spinner) Stop() {
	s.once.Do(func() { close(s.stop) })
	<-s.done
}

// ---------------------------------------------------------------------------
// Keyboard input
// ---------------------------------------------------------------------------

// Raw terminal state, kept globally so Restore can be called from a signal
// handler goroutine.
var (
	rawMu      sync.Mutex
	rawState   *term.State
	rawFd      int
	cursorCtrl bool // ANSI cursor control was used and must be undone
)

func (u *UI) enterRaw() error {
	st, err := term.MakeRaw(u.inFd)
	if err != nil {
		return err
	}
	rawMu.Lock()
	rawState, rawFd = st, u.inFd
	cursorCtrl = true
	rawMu.Unlock()
	fmt.Fprint(u.out, ansiHideCur)
	return nil
}

func (u *UI) leaveRaw() {
	Restore()
	// Drop the rest of any multi-byte key sequence so it does not leak into
	// the next line-based read.
	if n := u.in.Buffered(); n > 0 {
		_, _ = u.in.Discard(n)
	}
}

// Restore leaves raw mode and shows the cursor. Safe to call at any time.
func Restore() {
	rawMu.Lock()
	defer rawMu.Unlock()
	if rawState != nil {
		_ = term.Restore(rawFd, rawState)
		rawState = nil
	}
	if cursorCtrl {
		fmt.Fprint(os.Stderr, ansiShowCur)
	}
}

type keyKind int

const (
	keyNone keyKind = iota
	keyUp
	keyDown
	keyEnter
	keyCancel
	keyDigit
)

func (u *UI) readKey() (keyKind, int, error) {
	b, err := u.in.ReadByte()
	if err != nil {
		return keyNone, 0, err
	}
	switch {
	case b == 0x03 || b == 0x04: // Ctrl+C, Ctrl+D
		return keyCancel, 0, nil
	case b == '\r' || b == '\n' || b == ' ':
		return keyEnter, 0, nil
	case b == 'k' || b == 'w' || b == 'K' || b == 'W':
		return keyUp, 0, nil
	case b == 'j' || b == 's' || b == 'J' || b == 'S' || b == '\t':
		return keyDown, 0, nil
	case b == 'q' || b == 'Q':
		return keyCancel, 0, nil
	case b >= '1' && b <= '9':
		return keyDigit, int(b - '1'), nil
	case b == 0x1b:
		if u.in.Buffered() == 0 {
			return keyCancel, 0, nil // a lone Esc press
		}
		b2, _ := u.in.ReadByte()
		if b2 != '[' && b2 != 'O' {
			return keyNone, 0, nil
		}
		b3, _ := u.in.ReadByte()
		switch b3 {
		case 'A':
			return keyUp, 0, nil
		case 'B':
			return keyDown, 0, nil
		}
		// Consume the rest of longer sequences such as "ESC [ 5 ~".
		for (b3 < 0x40 || b3 > 0x7E) && u.in.Buffered() > 0 {
			b3, _ = u.in.ReadByte()
		}
	}
	return keyNone, 0, nil
}

// Item is one menu entry.
type Item struct {
	Label string
	Hint  string
}

// Select shows a menu and returns the index of the chosen item. Arrow keys
// (or j/k), Enter, digit shortcuts and q/Esc are supported.
func (u *UI) Select(title string, items []Item) (int, error) {
	if len(items) == 0 {
		return -1, errors.New("empty menu")
	}
	fmt.Fprintln(u.out)
	if title != "" {
		fmt.Fprintln(u.out, " "+u.Bold(title))
	}
	if !u.keys {
		return u.selectByNumber(items)
	}
	if err := u.enterRaw(); err != nil {
		return u.selectByNumber(items)
	}
	defer u.leaveRaw()

	labelWidth := 0
	for _, it := range items {
		if n := utf8.RuneCountInString(it.Label); n > labelWidth {
			labelWidth = n
		}
	}

	cur := 0
	draw := func(first bool) {
		if !first {
			fmt.Fprintf(u.out, "\x1b[%dA", len(items)+1)
		}
		for i, it := range items {
			num := u.Dim(fmt.Sprintf("%d.", i+1))
			label := pad(it.Label, labelWidth)
			if i == cur {
				fmt.Fprintf(u.out, "%s  %s %s %s  %s\r\n", ansiClearLn,
					u.Accent("►"), num, u.Bold(u.Accent(label)), u.Dim(it.Hint))
			} else {
				fmt.Fprintf(u.out, "%s    %s %s  %s\r\n", ansiClearLn, num, label, u.Dim(it.Hint))
			}
		}
		fmt.Fprintf(u.out, "%s   %s\r\n", ansiClearLn,
			u.Dim("↑/↓ move · Enter select · 1-9 jump · q quit"))
	}

	draw(true)
	for {
		k, digit, err := u.readKey()
		if err != nil {
			return -1, err
		}
		switch k {
		case keyUp:
			cur = (cur - 1 + len(items)) % len(items)
		case keyDown:
			cur = (cur + 1) % len(items)
		case keyEnter:
			return cur, nil
		case keyCancel:
			return -1, ErrCancelled
		case keyDigit:
			if digit < len(items) {
				cur = digit
				draw(false)
				return cur, nil
			}
			continue
		default:
			continue
		}
		draw(false)
	}
}

func (u *UI) selectByNumber(items []Item) (int, error) {
	for i, it := range items {
		fmt.Fprintf(u.out, "   %d) %s  %s\n", i+1, it.Label, u.Dim(it.Hint))
	}
	for {
		u.Prompt(fmt.Sprintf("Choose [1-%d, q to quit]: ", len(items)))
		line, err := u.in.ReadString('\n')
		if err != nil && line == "" {
			return -1, err
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		if choice == "q" {
			return -1, ErrCancelled
		}
		var n int
		if _, scanErr := fmt.Sscanf(choice, "%d", &n); scanErr == nil && n >= 1 && n <= len(items) {
			return n - 1, nil
		}
		u.Error("Please enter a number from the list.")
	}
}

// WaitKey shows msg and waits for any key (or Enter without raw mode).
func (u *UI) WaitKey(msg string) {
	fmt.Fprintln(u.out)
	if !u.keys {
		u.Prompt(msg + " (Enter) ")
		_, _ = u.in.ReadString('\n')
		return
	}
	fmt.Fprint(u.out, "   "+u.Dim(msg))
	if err := u.enterRaw(); err != nil {
		_, _ = u.in.ReadString('\n')
		return
	}
	_, _ = u.in.ReadByte()
	u.leaveRaw()
	fmt.Fprintln(u.out)
}

// pad right-pads s with spaces to width runes (or truncates it).
func pad(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n > width {
		r := []rune(s)
		return string(r[:width])
	}
	return s + strings.Repeat(" ", width-n)
}
