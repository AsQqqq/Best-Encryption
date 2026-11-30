package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"time"

	"bestencryption/internal/securemem"
	"bestencryption/internal/tui"
	"bestencryption/internal/vault"
)

const (
	bannerTitle    = "BEST ENCRYPTION  ·  seed phrase text vault"
	bannerSubtitle = "Argon2id + XChaCha20-Poly1305 · fully offline"

	// How many wrong seed phrases the UI accepts before going back to the
	// menu. Every attempt costs a full Argon2id run, which also slows down
	// guessing.
	maxDecryptAttempts = 3
)

// ---------------------------------------------------------------------------
// Main menu
// ---------------------------------------------------------------------------

func (a *app) tuiLoop() error {
	u := a.ui
	items := []tui.Item{
		{Label: "Encrypt text", Hint: "seed words or any text -> vault"},
		{Label: "Decrypt vault", Hint: "vault + seed phrase -> original text"},
		{Label: "How it works", Hint: "security notes"},
		{Label: "Quit", Hint: ""},
	}
	for {
		a.screen("")
		choice, err := u.Select("What do you want to do?", items)
		if err != nil {
			u.Clear()
			if errors.Is(err, tui.ErrCancelled) {
				return nil
			}
			return err
		}

		var actionErr error
		switch choice {
		case 0:
			actionErr = a.encrypt(options{})
		case 1:
			actionErr = a.decrypt(options{})
		case 2:
			a.about()
		case 3:
			u.Clear()
			return nil
		}
		if actionErr != nil && !errors.Is(actionErr, tui.ErrCancelled) {
			u.Println()
			u.Error(actionErr.Error())
			u.WaitKey("Press any key to return to the menu...")
		}
	}
}

// screen clears the terminal and draws the banner (UI mode only).
func (a *app) screen(title string) {
	if !a.tuiMode {
		return
	}
	a.ui.Clear()
	a.ui.Banner(bannerTitle, bannerSubtitle)
	if title != "" {
		a.ui.Title(title)
	}
}

func (a *app) about() {
	u := a.ui
	a.screen("How it works")
	u.Println()
	u.Info("Your seed phrase is stretched with Argon2id (256 MiB of memory, random")
	u.Hint("salt) into a 256-bit key. Every guess costs an attacker the same work.")
	u.Info("The text is encrypted with XChaCha20-Poly1305. A wrong phrase or any")
	u.Hint("change to the vault is detected and reveals nothing.")
	u.Info("The text is padded to 256-byte blocks, so 12 and 24 words look alike.")
	u.Info("Secrets live in locked memory (not swapped to disk) and are wiped")
	u.Hint("after use; core dumps are disabled.")
	u.Println()
	u.Warn("The program is open - all security is in your seed phrase.")
	u.Warn("Use a long, unique phrase. If you forget it, the data is gone.")
	u.WaitKey("Press any key to return to the menu...")
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

func (a *app) encrypt(opts options) error {
	u := a.ui
	a.screen("Encrypt text")

	u.Step(1, 3, "Your text")
	plaintext, err := a.readPlaintext(opts.in)
	if err != nil {
		return err
	}
	defer securemem.Wipe(plaintext)
	if len(bytes.TrimSpace(plaintext)) == 0 {
		return vault.ErrEmptyPlaintext
	}
	u.Success(fmt.Sprintf("Received %d words, %d bytes", countWords(plaintext), len(plaintext)))

	u.Step(2, 3, "Seed phrase")
	pass, err := a.readNewPassphrase()
	if err != nil {
		return err
	}
	defer pass.Destroy()

	u.Step(3, 3, "Encryption")
	spin := u.Spin("Deriving key with Argon2id (256 MiB)")
	blob, err := vault.Encrypt(plaintext, pass.Bytes(), vault.DefaultParams)
	spin.Stop()
	if err != nil {
		return err
	}
	u.Success("Text encrypted")

	// Self-check: make sure the vault really decrypts back to the input
	// before the user relies on it.
	spin = u.Spin("Verifying the vault")
	check, err := vault.Decrypt(blob, pass.Bytes())
	spin.Stop()
	if err != nil {
		return fmt.Errorf("self-check failed: %w", err)
	}
	ok := subtle.ConstantTimeCompare(check.Bytes(), plaintext) == 1
	check.Destroy()
	if !ok {
		return errors.New("self-check failed: decrypted text does not match the input")
	}
	u.Success("Verified: the vault decrypts back to your text")

	armored := []byte(vault.Armor(blob))

	if opts.out != "" {
		if err := writeFile(opts.out, armored, opts.force); err != nil {
			return err
		}
		u.Success("Vault saved to " + opts.out)
		return nil
	}

	u.Println()
	u.Rule("YOUR VAULT - copy all lines including BEGIN/END")
	if _, err := os.Stdout.Write(armored); err != nil {
		return err
	}
	u.Rule("")

	if !a.tuiMode {
		return nil
	}
	choice, err := u.Select("What next?", []tui.Item{
		{Label: "Save to file", Hint: "creates a .vault file (permissions 0600)"},
		{Label: "Back to menu", Hint: ""},
	})
	if err != nil || choice != 0 {
		return nil
	}
	if err := a.saveInteractive(armored, defaultName("vault", "vault")); err != nil {
		return err
	}
	u.WaitKey("Press any key to return to the menu...")
	return nil
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

func (a *app) decrypt(opts options) error {
	u := a.ui
	a.screen("Decrypt vault")

	u.Step(1, 2, "Encrypted vault")
	raw, err := a.readVaultText(opts.in)
	if err != nil {
		return err
	}
	blob, err := vault.Dearmor(raw)
	if err != nil {
		return err
	}
	u.Success(fmt.Sprintf("Vault loaded (%d bytes)", len(blob)))

	u.Step(2, 2, "Seed phrase")
	var plain *securemem.Buffer
	for attempt := 1; ; attempt++ {
		pass, err := a.readPassphrase("Seed phrase:  ")
		if err != nil {
			return err
		}
		if pass.Len() == 0 {
			pass.Destroy()
			return vault.ErrEmptyPassphrase
		}
		spin := u.Spin("Deriving key with Argon2id")
		plain, err = vault.Decrypt(blob, pass.Bytes())
		spin.Stop()
		pass.Destroy()
		if err == nil {
			break
		}
		if !errors.Is(err, vault.ErrDecrypt) || !a.interactive || attempt >= maxDecryptAttempts {
			return err
		}
		u.Error(fmt.Sprintf("Wrong seed phrase (attempt %d of %d), try again.", attempt, maxDecryptAttempts))
	}
	defer plain.Destroy()
	u.Success("Decrypted")

	if opts.out != "" {
		if err := writeFile(opts.out, plain.Bytes(), opts.force); err != nil {
			return err
		}
		u.Success("Decrypted text saved to " + opts.out)
		return nil
	}

	u.Println()
	u.Rule("DECRYPTED TEXT")
	if _, err := os.Stdout.Write(plain.Bytes()); err != nil {
		return err
	}
	if b := plain.Bytes(); len(b) == 0 || b[len(b)-1] != '\n' {
		fmt.Fprintln(os.Stdout)
	}
	u.Rule("")

	if !a.tuiMode {
		return nil
	}
	u.Warn("Make sure nobody can see your screen.")
	choice, err := u.Select("What next?", []tui.Item{
		{Label: "Clear screen and go back", Hint: "wipes the text from the terminal"},
		{Label: "Save to file", Hint: "stores the text UNENCRYPTED"},
	})
	if err == nil && choice == 1 {
		if err := a.saveInteractive(plain.Bytes(), defaultName("decrypted", "txt")); err != nil {
			u.Error(err.Error())
		}
		u.WaitKey("Press any key to clear the screen and return to the menu...")
	}
	u.Clear()
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// saveInteractive asks for a file name (with a default) and writes data,
// offering to overwrite an existing file.
func (a *app) saveInteractive(data []byte, def string) error {
	u := a.ui
	u.Println()
	u.Prompt(fmt.Sprintf("File name [%s]: ", def))
	line, err := a.readLine()
	if err != nil {
		return err
	}
	path := cleanPath(line)
	if path == "" {
		path = def
	}
	err = writeFile(path, data, false)
	if errors.Is(err, errFileExists) {
		ok, cerr := a.confirm(path + " already exists. Overwrite? [y/N]: ")
		if cerr != nil {
			return cerr
		}
		if !ok {
			u.Info("Not saved.")
			return nil
		}
		err = writeFile(path, data, true)
	}
	if err != nil {
		return err
	}
	u.Success("Saved to " + path)
	return nil
}

func defaultName(prefix, ext string) string {
	return fmt.Sprintf("%s-%s.%s", prefix, time.Now().Format("20060102-150405"), ext)
}
