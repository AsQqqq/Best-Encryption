//go:build !windows

package clipboard

import (
	"bytes"
	"crypto/subtle"
	"os"
	"os/exec"
	"runtime"

	"bestencryption/internal/securemem"
)

// tool describes one clipboard command-line backend. Data is always passed
// through stdin/stdout, never as command-line arguments.
type tool struct {
	copyCmd  []string
	pasteCmd []string
	clearCmd []string // nil: copy an empty string
}

func detect() (tool, error) {
	if runtime.GOOS == "darwin" {
		return tool{copyCmd: []string{"pbcopy"}, pasteCmd: []string{"pbpaste"}}, nil
	}
	candidates := []struct {
		env string
		t   tool
	}{
		{"WAYLAND_DISPLAY", tool{
			copyCmd:  []string{"wl-copy"},
			pasteCmd: []string{"wl-paste", "--no-newline"},
			clearCmd: []string{"wl-copy", "--clear"},
		}},
		{"DISPLAY", tool{
			copyCmd:  []string{"xclip", "-selection", "clipboard"},
			pasteCmd: []string{"xclip", "-selection", "clipboard", "-o"},
		}},
		{"DISPLAY", tool{
			copyCmd:  []string{"xsel", "--clipboard", "--input"},
			pasteCmd: []string{"xsel", "--clipboard", "--output"},
			clearCmd: []string{"xsel", "--clipboard", "--clear"},
		}},
	}
	for _, c := range candidates {
		if os.Getenv(c.env) == "" {
			continue
		}
		if _, err := exec.LookPath(c.t.copyCmd[0]); err == nil {
			return c.t, nil
		}
	}
	return tool{}, ErrUnavailable
}

func run(argv []string, stdin []byte) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.Run()
}

func write(data []byte) error {
	t, err := detect()
	if err != nil {
		return err
	}
	return run(t.copyCmd, data)
}

func clearIfEqual(data []byte) error {
	t, err := detect()
	if err != nil {
		return err
	}
	current, err := exec.Command(t.pasteCmd[0], t.pasteCmd[1:]...).Output()
	defer securemem.Wipe(current)
	if err != nil {
		return err
	}
	if len(current) != len(data) || subtle.ConstantTimeCompare(current, data) != 1 {
		return nil // the user copied something else meanwhile; keep it
	}
	if t.clearCmd != nil {
		return run(t.clearCmd, nil)
	}
	return run(t.copyCmd, nil)
}
