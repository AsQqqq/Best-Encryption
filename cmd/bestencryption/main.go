// Command bestencryption encrypts any text (for example 1, 12, 24 or 128 seed
// words) with a free-form seed phrase, and decrypts it back.
//
// Usage:
//
//	bestencryption                      interactive terminal UI
//	bestencryption encrypt [flags]      encrypt text (scriptable)
//	bestencryption decrypt [flags]      decrypt a vault (scriptable)
//
// Flags (both commands):
//
//	-in FILE    read input from FILE instead of pasting it
//	-out FILE   write the result to FILE (created with 0600 permissions)
//	-force      overwrite FILE given with -out if it already exists
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"bestencryption/internal/securemem"
	"bestencryption/internal/tui"
)

const appName = "bestencryption"

// version is set at build time: go build -ldflags "-X main.version=v1.2.3".
var version = "dev"

type options struct {
	in    string
	out   string
	force bool
}

type app struct {
	in          *bufio.Reader
	ui          *tui.UI
	interactive bool // stdin is a terminal
	tuiMode     bool // running the full-screen menu UI
}

func main() {
	hardenErr := securemem.HardenProcess()
	ansiOK := securemem.EnableVirtualTerminal()
	installSignalHandler()

	in := bufio.NewReader(os.Stdin)
	a := &app{
		in:          in,
		ui:          tui.New(in, os.Stdin, os.Stderr, ansiOK),
		interactive: term.IsTerminal(int(os.Stdin.Fd())),
	}
	if hardenErr != nil {
		a.ui.Warn(hardenErr.Error())
	}

	if err := a.run(os.Args[1:]); err != nil {
		a.ui.Error(err.Error())
		os.Exit(1)
	}
}

func installSignalHandler() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		securemem.RestoreTerminal()
		tui.Restore()
		fmt.Fprintln(os.Stderr, "\naborted")
		os.Exit(130)
	}()
}

func (a *app) run(args []string) error {
	if len(args) == 0 {
		if !a.interactive {
			printUsage(os.Stderr)
			return errors.New("no command given")
		}
		a.tuiMode = true
		return a.tuiLoop()
	}
	switch args[0] {
	case "encrypt", "enc", "e":
		opts, err := parseOptions("encrypt", args[1:])
		if err != nil {
			return err
		}
		return a.encrypt(opts)
	case "decrypt", "dec", "d":
		opts, err := parseOptions("decrypt", args[1:])
		if err != nil {
			return err
		}
		return a.decrypt(opts)
	case "help", "-h", "-help", "--help":
		printUsage(os.Stdout)
		return nil
	case "version", "-v", "-version", "--version":
		fmt.Println(appName, version)
		return nil
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func parseOptions(name string, args []string) (options, error) {
	var opts options
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&opts.in, "in", "", "read input from `FILE` instead of pasting it")
	fs.StringVar(&opts.out, "out", "", "write the result to `FILE`")
	fs.BoolVar(&opts.force, "force", false, "overwrite the -out file if it exists")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%[1]s - encrypt text (e.g. seed words) with your own seed phrase

Usage:
  %[1]s                     interactive terminal UI
  %[1]s encrypt [flags]     encrypt pasted text or a file
  %[1]s decrypt [flags]     decrypt a pasted vault or a vault file
  %[1]s version             print the version

Flags:
  -in FILE    read input from FILE instead of pasting it
  -out FILE   write the result to FILE (permissions 0600)
  -force      overwrite the -out file if it already exists

Environment:
  NO_COLOR=1  disable colors and the arrow-key menu

Without the exact seed phrase the vault cannot be decrypted, even with full
knowledge of this program. Forgetting the phrase means losing the data.
`, appName)
}
