// Command bestencryption encrypts any text (for example 1, 12, 24 or 128 seed
// words) and decrypts it back. Three encryption types are available:
//
//   - seed phrase: one phrase opens the vault;
//   - seed phrase + key file: the phrase and a file are both required;
//   - split: the text is split into N shares, any K of them restore it.
//
// Usage:
//
//	bestencryption                      interactive terminal UI
//	bestencryption encrypt [flags]      encrypt text (scriptable)
//	bestencryption decrypt [flags]      decrypt a vault or restore shares
//	bestencryption keygen -out FILE     create a random key file
//	bestencryption version              print the version
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"bestencryption/internal/clipboard"
	"bestencryption/internal/securemem"
	"bestencryption/internal/tui"
)

const appName = "bestencryption"

// version is set at build time: go build -ldflags "-X main.version=v1.2.3".
var version = "dev"

// stringList is a repeatable string flag (-in a -in b).
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type options struct {
	in        stringList
	out       string
	force     bool
	mode      string
	keyFile   string
	threshold int
	shares    int
	qr        string
	copy      bool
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

	err := a.run(os.Args[1:])
	clipboard.ClearAll()
	if err != nil {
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
		clipboard.ClearAll()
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
	case "keygen":
		opts, err := parseOptions("keygen", args[1:])
		if err != nil {
			return err
		}
		return a.keygen(opts)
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
	fs.StringVar(&opts.out, "out", "", "write the result to `FILE`")
	fs.BoolVar(&opts.force, "force", false, "overwrite existing output files")
	if name != "keygen" {
		fs.Var(&opts.in, "in", "read input from `FILE` (decrypt: repeat for several shares)")
		fs.StringVar(&opts.keyFile, "keyfile", "", "key `FILE` for the seed phrase + key file type")
		fs.BoolVar(&opts.copy, "copy", false, "copy the result to the clipboard (cleared after 30 s)")
	}
	if name == "encrypt" {
		fs.StringVar(&opts.mode, "mode", "phrase", "encryption type: phrase, keyfile or split")
		fs.IntVar(&opts.threshold, "threshold", 2, "split: shares needed to restore (K)")
		fs.IntVar(&opts.shares, "shares", 3, "split: shares to create (N)")
		fs.StringVar(&opts.qr, "qr", "", "also save the result as a QR code PNG `FILE`")
	}
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%[1]s - encrypt text (e.g. seed words) with your own secret

Usage:
  %[1]s                       interactive terminal UI
  %[1]s encrypt [flags]       encrypt pasted text or a file
  %[1]s decrypt [flags]       decrypt a vault or restore text from shares
  %[1]s keygen -out FILE      create a random key file
  %[1]s version               print the version

Encryption types (encrypt -mode):
  phrase    a seed phrase opens the vault (default)
  keyfile   the seed phrase AND a key file are required (-keyfile FILE)
  split     the text is split into N shares; any K restore it
            (-shares N -threshold K, no seed phrase)

Flags:
  -in FILE       read input from FILE instead of pasting it
                 (decrypt: repeat -in for several share files)
  -out FILE      write the result to FILE (permissions 0600);
                 split: FILE-1-of-N.share, FILE-2-of-N.share, ...
  -keyfile FILE  key file for the keyfile type
  -qr FILE.png   encrypt: also save the result as a QR code image
  -copy          copy the result to the clipboard, cleared after 30 s
  -force         overwrite existing output files

Decryption detects the type automatically.

Environment:
  NO_COLOR=1     disable colors and the arrow-key menu

Without the exact secret a vault cannot be decrypted, even with full
knowledge of this program. Losing it means losing the data.
`, appName)
}
