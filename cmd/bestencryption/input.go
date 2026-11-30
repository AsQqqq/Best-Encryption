package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"bestencryption/internal/securemem"
	"bestencryption/internal/vault"
)

const (
	maxPassphraseBytes = 4096

	// Phrases shorter than this trigger a warning: they can be brute-forced
	// by anyone who gets hold of the vault.
	minRecommendedPassphraseRunes = 16

	// How many times the user may retype a mismatching phrase.
	maxPassphraseAttempts = 3

	// Maximum size of a vault or share file / pasted text.
	maxVaultTextSize = 4*vault.MaxPlaintextSize/3 + 64*1024
)

var errFileExists = errors.New("file already exists")

// ---------------------------------------------------------------------------
// Text input
// ---------------------------------------------------------------------------

func (a *app) readPlaintext(path string) ([]byte, error) {
	if path != "" {
		return readFileLimited(path, vault.MaxPlaintextSize)
	}
	a.ui.Hint("Paste seed words or any other text (multiple lines are fine).")
	a.ui.Hint("Finish with an empty line - press Enter twice.")
	a.ui.Println()
	return a.readBlock(false, vault.MaxPlaintextSize)
}

// readArmored reads armored text: pasted (one or more BEGIN ... END blocks)
// or the path to a file typed or dragged into the terminal.
func (a *app) readArmored(what string) ([]byte, error) {
	a.ui.Hint(fmt.Sprintf("Paste the %s (BEGIN ... END block), or type / drag & drop", what))
	a.ui.Hint("the path to the file and press Enter twice.")
	a.ui.Println()
	block, err := a.readBlock(true, maxVaultTextSize)
	if err != nil {
		return nil, err
	}
	if !bytes.ContainsRune(block, '\n') {
		if p := cleanPath(string(block)); isRegularFile(p) {
			a.ui.Success("Reading file " + p)
			return readFileLimited(p, maxVaultTextSize)
		}
	}
	return block, nil
}

// readBlock reads lines until an empty line or EOF. Leading empty lines are
// skipped. When stopAtArmorEnd is set, an END armor line also ends input.
func (a *app) readBlock(stopAtArmorEnd bool, limit int) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(4096)
	for {
		line, err := a.in.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			securemem.Wipe(line)
			securemem.Wipe(buf.Bytes())
			return nil, err
		}
		content := bytes.TrimRight(line, "\r\n")
		if len(bytes.TrimSpace(content)) == 0 {
			securemem.Wipe(line)
			if buf.Len() > 0 || errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		if buf.Len() > 0 {
			buf.WriteByte('\n')
		}
		buf.Write(content)
		isEnd := stopAtArmorEnd && vault.IsArmorEnd(content)
		securemem.Wipe(line)
		if buf.Len() > limit {
			securemem.Wipe(buf.Bytes())
			return nil, vault.ErrTooLarge
		}
		if isEnd || errors.Is(err, io.EOF) {
			break
		}
	}
	return buf.Bytes(), nil
}

func (a *app) readLine() (string, error) {
	line, err := a.in.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (a *app) confirm(prompt string) (bool, error) {
	a.ui.Prompt(prompt)
	line, err := a.readLine()
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// readInt asks for a whole number in [min, max].
func (a *app) readInt(prompt string, min, max int) (int, error) {
	for {
		a.ui.Prompt(fmt.Sprintf("%s [%d-%d]: ", prompt, min, max))
		line, err := a.readLine()
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err == nil && n >= min && n <= max {
			return n, nil
		}
		a.ui.Error(fmt.Sprintf("Please enter a number from %d to %d.", min, max))
	}
}

// ---------------------------------------------------------------------------
// Seed phrase input
// ---------------------------------------------------------------------------

// readPassphrase reads the seed phrase as one line. On a terminal the input
// is masked with '*' and read by the native layer straight into locked
// memory.
func (a *app) readPassphrase(prompt string) (*securemem.Buffer, error) {
	a.ui.Prompt(prompt)
	if a.interactive {
		// Anything still buffered here is leftover pasted text, never the
		// phrase; drop it so it cannot leak into the phrase.
		if n := a.in.Buffered(); n > 0 {
			_, _ = a.in.Discard(n)
		}
		buf, err := securemem.ReadSecret(maxPassphraseBytes, true)
		if err != nil {
			return nil, fmt.Errorf("reading seed phrase: %w", err)
		}
		return buf, nil
	}

	line, err := a.in.ReadBytes('\n')
	defer securemem.Wipe(line)
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return nil, errors.New("no seed phrase provided")
	}
	content := bytes.TrimRight(line, "\r\n")
	if len(content) > maxPassphraseBytes {
		return nil, securemem.ErrTooLong
	}
	return securemem.FromBytes(content)
}

// readNewPassphrase asks for a new seed phrase twice and shows a strength
// meter. warnWeak asks for confirmation of weak phrases (skipped when a key
// file adds its own strength).
func (a *app) readNewPassphrase(warnWeak bool) (*securemem.Buffer, error) {
	a.ui.Hint("One line, anything you like: words, symbols, any language.")
	a.ui.Hint("Every character, space and letter case matters.")
	a.ui.Println()

	for attempt := 1; ; attempt++ {
		first, err := a.readPassphrase("Seed phrase:  ")
		if err != nil {
			return nil, err
		}
		if first.Len() == 0 {
			first.Destroy()
			return nil, vault.ErrEmptyPassphrase
		}
		if !utf8.Valid(first.Bytes()) {
			first.Destroy()
			return nil, securemem.ErrEncoding
		}

		level, verdict := passphraseStrength(first.Bytes())
		a.ui.Meter("strength", level, verdict)

		runes := utf8.RuneCount(first.Bytes())
		if warnWeak && (runes < minRecommendedPassphraseRunes || level <= 1) {
			a.ui.Warn(fmt.Sprintf("This phrase is weak (%d characters). Anyone who gets the vault", runes))
			a.ui.Warn("could guess it. Use 5+ unrelated words or 16+ mixed characters.")
			if a.interactive {
				ok, err := a.confirm("Use it anyway? [y/N]: ")
				if err != nil || !ok {
					first.Destroy()
					if err != nil {
						return nil, err
					}
					return nil, errors.New("aborted: choose a stronger seed phrase")
				}
			}
		}
		if b := first.Bytes(); unicode.IsSpace(rune(b[0])) || unicode.IsSpace(rune(b[len(b)-1])) {
			a.ui.Warn("The phrase starts or ends with a space - it is part of the phrase.")
		}

		second, err := a.readPassphrase("Repeat:       ")
		if err != nil {
			first.Destroy()
			return nil, err
		}
		match := subtle.ConstantTimeCompare(first.Bytes(), second.Bytes()) == 1
		second.Destroy()
		if match {
			a.ui.Success("Seed phrase confirmed")
			return first, nil
		}
		first.Destroy()
		if !a.interactive || attempt >= maxPassphraseAttempts {
			return nil, errors.New("seed phrases do not match")
		}
		a.ui.Error("The phrases do not match, please try again.")
		a.ui.Println()
	}
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

func readFileLimited(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		securemem.Wipe(data)
		return nil, err
	}
	if len(data) > limit {
		securemem.Wipe(data)
		return nil, vault.ErrTooLarge
	}
	return data, nil
}

// openKeyFile hashes a key file from disk without loading it into memory.
func openKeyFile(path string) (*vault.KeyFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return vault.ReadKeyFile(f)
}

func writeFile(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !force {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s: %w (use -force to overwrite)", path, errFileExists)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func isRegularFile(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// numberedPath turns "wallet" or "wallet.share" into "wallet-2-of-5.share".
func numberedPath(base string, i, n int, ext string) string {
	base = strings.TrimSuffix(base, ext)
	return fmt.Sprintf("%s-%d-of-%d%s", base, i, n, ext)
}

// cleanPath turns a typed or drag-and-dropped path into a usable one:
// surrounding quotes are removed, shell escapes ("\ ") are undone on
// macOS/Linux and a leading "~/" is expanded.
func cleanPath(raw string) string {
	p := strings.TrimSpace(raw)
	if len(p) >= 2 {
		if (p[0] == '"' && p[len(p)-1] == '"') || (p[0] == '\'' && p[len(p)-1] == '\'') {
			p = p[1 : len(p)-1]
		}
	}
	if runtime.GOOS != "windows" && strings.Contains(p, `\`) {
		var sb strings.Builder
		for i := 0; i < len(p); i++ {
			if p[i] == '\\' && i+1 < len(p) {
				i++
			}
			sb.WriteByte(p[i])
		}
		p = sb.String()
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, p[2:])
		}
	}
	return p
}

func countWords(b []byte) int {
	return len(bytes.Fields(b))
}
