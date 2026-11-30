package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"bestencryption/internal/clipboard"
	"bestencryption/internal/qrcode"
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

// mode is an encryption type.
type mode int

const (
	modePhrase mode = iota
	modeKeyFile
	modeSplit
)

func parseMode(s string) (mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "phrase":
		return modePhrase, nil
	case "keyfile", "key-file":
		return modeKeyFile, nil
	case "split", "shares", "shamir":
		return modeSplit, nil
	default:
		return 0, fmt.Errorf("unknown -mode %q (use phrase, keyfile or split)", s)
	}
}

var encryptTypeItems = []tui.Item{
	{Label: "Seed phrase", Hint: "one phrase opens the vault"},
	{Label: "Seed phrase + key file", Hint: "the phrase and a file are both required"},
	{Label: "Split into shares", Hint: "any K of N shares restore the text, no phrase"},
	{Label: "Back", Hint: ""},
}

var decryptTypeItems = []tui.Item{
	{Label: "Seed phrase", Hint: "vault + seed phrase"},
	{Label: "Seed phrase + key file", Hint: "vault + seed phrase + key file"},
	{Label: "Restore from shares", Hint: "any K of N shares"},
	{Label: "Back", Hint: ""},
}

func (a *app) chooseType(title string, items []tui.Item) (mode, error) {
	choice, err := a.ui.Select(title, items)
	if err != nil {
		return 0, err
	}
	if choice == len(items)-1 {
		return 0, tui.ErrCancelled
	}
	return mode(choice), nil
}

// ---------------------------------------------------------------------------
// Main menu
// ---------------------------------------------------------------------------

func (a *app) tuiLoop() error {
	u := a.ui
	items := []tui.Item{
		{Label: "Encrypt", Hint: "text -> vault or shares"},
		{Label: "Decrypt", Hint: "vault or shares -> original text"},
		{Label: "Create a key file", Hint: "random file for the key file type"},
		{Label: "How it works", Hint: "encryption types and security"},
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
			actionErr = a.createKeyFileScreen()
		case 3:
			a.about()
		case 4:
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
	u.Info("Seed phrase: the phrase is stretched with Argon2id (256 MiB, random")
	u.Hint("salt) into a 256-bit key. Every guess costs an attacker the same work.")
	u.Info("Seed phrase + key file: the key is derived from the phrase AND the")
	u.Hint("file. Either one alone is useless. Any file works; it must not change.")
	u.Info("Split into shares (Shamir): the text is encrypted with a random key")
	u.Hint("that is split into N shares. Any K restore it; fewer reveal nothing.")
	u.Println()
	u.Info("Encryption is XChaCha20-Poly1305: a wrong secret or a modified vault")
	u.Hint("is detected and reveals nothing. Text is padded to 256-byte blocks.")
	u.Info("Secrets live in locked memory and are wiped after use; the clipboard")
	u.Hint("is cleared after 30 s; core dumps are disabled.")
	u.Println()
	u.Warn("The program is open - all security is in your secrets.")
	u.Warn("Lose the phrase, the key file or too many shares, and the data is gone.")
	u.WaitKey("Press any key to return to the menu...")
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

func (a *app) encrypt(opts options) error {
	m, err := parseMode(opts.mode)
	if err != nil {
		return err
	}
	if len(opts.in) > 1 {
		return errors.New("encrypt accepts only one -in file")
	}
	if a.tuiMode {
		a.screen("Encrypt")
		if m, err = a.chooseType("Encryption type", encryptTypeItems); err != nil {
			return err
		}
	}
	if opts.copy && (!a.interactive || m == modeSplit) {
		return errors.New("-copy needs an interactive terminal and is not available for split")
	}
	if m == modeSplit {
		return a.encryptSplit(opts)
	}
	return a.encryptVault(opts, m)
}

func firstInput(opts options) string {
	if len(opts.in) == 0 {
		return ""
	}
	return opts.in[0]
}

func (a *app) encryptVault(opts options, m mode) error {
	u := a.ui
	total, title := 3, "Encrypt with seed phrase"
	if m == modeKeyFile {
		total, title = 4, "Encrypt with seed phrase + key file"
	}
	a.screen(title)

	u.Step(1, total, "Your text")
	plaintext, err := a.readPlaintext(firstInput(opts))
	if err != nil {
		return err
	}
	defer securemem.Wipe(plaintext)
	if len(bytes.TrimSpace(plaintext)) == 0 {
		return vault.ErrEmptyPlaintext
	}
	u.Success(fmt.Sprintf("Received %d words, %d bytes", countWords(plaintext), len(plaintext)))

	u.Step(2, total, "Seed phrase")
	pass, err := a.readNewPassphrase(m == modePhrase)
	if err != nil {
		return err
	}
	defer pass.Destroy()

	var kf *vault.KeyFile
	if m == modeKeyFile {
		u.Step(3, total, "Key file")
		if kf, err = a.obtainKeyFile(opts.keyFile, true); err != nil {
			return err
		}
		defer kf.Destroy()
	}

	u.Step(total, total, "Encryption")
	spin := u.Spin("Deriving key with Argon2id (256 MiB)")
	var blob []byte
	if kf != nil {
		blob, err = vault.EncryptWithKeyFile(plaintext, pass.Bytes(), kf, vault.DefaultParams)
	} else {
		blob, err = vault.Encrypt(plaintext, pass.Bytes(), vault.DefaultParams)
	}
	spin.Stop()
	if err != nil {
		return err
	}
	u.Success("Text encrypted")

	// Self-check: make sure the vault really decrypts back to the input
	// before the user relies on it.
	spin = u.Spin("Verifying the vault")
	var check *securemem.Buffer
	if kf != nil {
		check, err = vault.DecryptWithKeyFile(blob, pass.Bytes(), kf)
	} else {
		check, err = vault.Decrypt(blob, pass.Bytes())
	}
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

	return a.deliverVault(opts, []byte(vault.Armor(blob)))
}

func (a *app) deliverVault(opts options, armored []byte) error {
	u := a.ui
	if opts.out != "" {
		if err := writeFile(opts.out, armored, opts.force); err != nil {
			return err
		}
		u.Success("Vault saved to " + opts.out)
	}
	if opts.qr != "" {
		png, err := qrcode.PNG(string(armored))
		if err != nil {
			return err
		}
		if err := writeFile(opts.qr, png, opts.force); err != nil {
			return err
		}
		u.Success("QR code saved to " + opts.qr)
	}
	if opts.out == "" {
		u.Println()
		u.Rule("YOUR VAULT - copy all lines including BEGIN/END")
		if _, err := os.Stdout.Write(armored); err != nil {
			return err
		}
		u.Rule("")
	}
	if opts.copy {
		return a.copyAndWait(armored)
	}
	if !a.tuiMode {
		return nil
	}

	items := []tui.Item{
		{Label: "Save to file", Hint: ".vault file, permissions 0600"},
		{Label: "Copy to clipboard", Hint: "cleared after 30 s"},
		{Label: "Show QR code", Hint: "scan with a phone or photograph"},
		{Label: "Save QR code as PNG", Hint: "image for printing"},
		{Label: "Back to menu", Hint: ""},
	}
	for {
		choice, err := u.Select("What next?", items)
		if err != nil || choice == len(items)-1 {
			return nil
		}
		var actErr error
		switch choice {
		case 0:
			actErr = a.saveInteractive(armored, defaultName("vault", "vault"))
		case 1:
			actErr = a.copyToClipboard(armored)
		case 2:
			a.showQR(string(armored), "Vault")
		case 3:
			actErr = a.saveQR(string(armored), defaultName("vault-qr", "png"))
		}
		if actErr != nil {
			u.Error(actErr.Error())
		}
	}
}

func (a *app) encryptSplit(opts options) error {
	u := a.ui
	a.screen("Split into shares")
	k, n := opts.threshold, opts.shares
	step := 1
	total := 2
	if a.tuiMode {
		total = 3
		u.Step(step, total, "Shares")
		u.Hint("The text is split into N shares. Any K of them restore it;")
		u.Hint("fewer than K reveal nothing. No seed phrase is needed.")
		var err error
		if k, n, err = a.chooseThreshold(); err != nil {
			return err
		}
		step++
	}
	if n < vault.MinShares || n > vault.MaxShares || k < 2 || k > n {
		return vault.ErrInvalidThreshold
	}

	u.Step(step, total, "Your text")
	plaintext, err := a.readPlaintext(firstInput(opts))
	if err != nil {
		return err
	}
	defer securemem.Wipe(plaintext)
	if len(bytes.TrimSpace(plaintext)) == 0 {
		return vault.ErrEmptyPlaintext
	}
	u.Success(fmt.Sprintf("Received %d words, %d bytes", countWords(plaintext), len(plaintext)))

	u.Step(step+1, total, "Splitting")
	shares, err := vault.Split(plaintext, k, n)
	if err != nil {
		return err
	}
	// Self-check with two different groups of K shares.
	for _, group := range [][][]byte{shares[:k], shares[n-k:]} {
		plain, err := vault.Combine(group)
		if err != nil {
			return fmt.Errorf("self-check failed: %w", err)
		}
		ok := subtle.ConstantTimeCompare(plain.Bytes(), plaintext) == 1
		plain.Destroy()
		if !ok {
			return errors.New("self-check failed: restored text does not match the input")
		}
	}
	u.Success(fmt.Sprintf("Created %d shares, any %d restore the text (verified)", n, k))

	armored := make([]string, n)
	for i, s := range shares {
		armored[i] = vault.Armor(s)
	}
	return a.deliverShares(opts, armored, k)
}

func (a *app) chooseThreshold() (k, n int, err error) {
	presets := []struct{ k, n int }{{2, 3}, {3, 5}, {4, 7}}
	items := make([]tui.Item, 0, len(presets)+2)
	for _, p := range presets {
		items = append(items, tui.Item{
			Label: fmt.Sprintf("%d of %d", p.k, p.n),
			Hint:  fmt.Sprintf("%d shares, any %d restore the text", p.n, p.k),
		})
	}
	items = append(items, tui.Item{Label: "Custom", Hint: fmt.Sprintf("choose K and N (N up to %d)", vault.MaxShares)})
	items = append(items, tui.Item{Label: "Back", Hint: ""})

	choice, err := a.ui.Select("How many shares?", items)
	if err != nil {
		return 0, 0, err
	}
	switch {
	case choice < len(presets):
		return presets[choice].k, presets[choice].n, nil
	case choice == len(presets):
		if n, err = a.readInt("Total shares (N)", vault.MinShares, vault.MaxShares); err != nil {
			return 0, 0, err
		}
		if k, err = a.readInt("Shares needed to restore (K)", 2, n); err != nil {
			return 0, 0, err
		}
		return k, n, nil
	default:
		return 0, 0, tui.ErrCancelled
	}
}

func (a *app) deliverShares(opts options, armored []string, k int) error {
	u := a.ui
	n := len(armored)
	if opts.out != "" {
		for i, s := range armored {
			path := numberedPath(opts.out, i+1, n, ".share")
			if err := writeFile(path, []byte(s), opts.force); err != nil {
				return err
			}
			u.Success("Share saved to " + path)
		}
	}
	if opts.qr != "" {
		for i, s := range armored {
			png, err := qrcode.PNG(s)
			if err != nil {
				return err
			}
			path := numberedPath(opts.qr, i+1, n, ".png")
			if err := writeFile(path, png, opts.force); err != nil {
				return err
			}
			u.Success("QR code saved to " + path)
		}
	}
	if opts.out == "" {
		for i, s := range armored {
			u.Println()
			u.Rule(fmt.Sprintf("SHARE %d OF %d", i+1, n))
			if _, err := os.Stdout.WriteString(s); err != nil {
				return err
			}
		}
		u.Rule("")
	}
	u.Warn(fmt.Sprintf("Keep the shares in different places. Any %d of %d restore the text.", k, n))
	if !a.tuiMode {
		return nil
	}

	items := []tui.Item{
		{Label: "Save all shares to files", Hint: "NAME-1-of-N.share, ..."},
		{Label: "Show QR codes", Hint: "one share at a time"},
		{Label: "Save QR codes as PNG", Hint: "NAME-1-of-N.png, ..."},
		{Label: "Back to menu", Hint: ""},
	}
	for {
		choice, err := u.Select("What next?", items)
		if err != nil || choice == len(items)-1 {
			return nil
		}
		var actErr error
		switch choice {
		case 0:
			actErr = a.saveNumbered(armored, "shares", ".share", func(s string) ([]byte, error) { return []byte(s), nil })
		case 1:
			for i, s := range armored {
				a.ui.Clear()
				a.showQR(s, fmt.Sprintf("Share %d of %d", i+1, n))
				if i < n-1 {
					u.WaitKey("Press any key for the next share...")
				} else {
					u.WaitKey("Press any key to continue...")
				}
			}
		case 2:
			actErr = a.saveNumbered(armored, "shares-qr", ".png", func(s string) ([]byte, error) { return qrcode.PNG(s) })
		}
		if actErr != nil {
			u.Error(actErr.Error())
		}
	}
}

// saveNumbered asks for a file name prefix and writes one file per item.
func (a *app) saveNumbered(items []string, prefix, ext string, render func(string) ([]byte, error)) error {
	def := strings.TrimSuffix(defaultName(prefix, "x"), ".x")
	a.ui.Println()
	a.ui.Prompt(fmt.Sprintf("File name prefix [%s]: ", def))
	line, err := a.readLine()
	if err != nil {
		return err
	}
	base := cleanPath(line)
	if base == "" {
		base = def
	}
	for i, s := range items {
		data, err := render(s)
		if err != nil {
			return err
		}
		path := numberedPath(base, i+1, len(items), ext)
		if err := writeFile(path, data, false); err != nil {
			return err
		}
		a.ui.Success("Saved " + path)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

func (a *app) decrypt(opts options) error {
	if opts.copy && !a.interactive {
		return errors.New("-copy needs an interactive terminal")
	}
	if a.tuiMode {
		a.screen("Decrypt")
		m, err := a.chooseType("What do you want to open?", decryptTypeItems)
		if err != nil {
			return err
		}
		if m == modeSplit {
			a.screen("Restore from shares")
			return a.restoreShares(opts, nil)
		}
		return a.decryptVaultScreen(opts, m)
	}

	// Command line: the type is detected from the input.
	blobs, err := a.readBlobs(opts)
	if err != nil {
		return err
	}
	if vault.KindOf(blobs[0]) == vault.KindShare {
		return a.restoreShares(opts, blobs)
	}
	if len(blobs) != 1 {
		return vault.ErrMultipleBlocks
	}
	m := modePhrase
	if vault.KindOf(blobs[0]) == vault.KindKeyFile {
		m = modeKeyFile
	}
	return a.openVault(opts, blobs[0], m, 1)
}

// readBlobs reads every vault or share from -in files or pasted text.
func (a *app) readBlobs(opts options) ([][]byte, error) {
	var blobs [][]byte
	if len(opts.in) > 0 {
		for _, path := range opts.in {
			raw, err := readFileLimited(path, maxVaultTextSize)
			if err != nil {
				return nil, err
			}
			found, err := vault.DearmorAll(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			blobs = append(blobs, found...)
		}
		return blobs, nil
	}
	raw, err := a.readArmored("vault or shares")
	if err != nil {
		return nil, err
	}
	return vault.DearmorAll(raw)
}

func (a *app) decryptVaultScreen(opts options, m mode) error {
	u := a.ui
	title := "Decrypt with seed phrase"
	if m == modeKeyFile {
		title = "Decrypt with seed phrase + key file"
	}
	a.screen(title)

	total := 2
	if m == modeKeyFile {
		total = 3
	}
	u.Step(1, total, "Encrypted vault")
	raw, err := a.readArmored("vault")
	if err != nil {
		return err
	}
	blob, err := vault.Dearmor(raw)
	if err != nil {
		return err
	}
	switch vault.KindOf(blob) {
	case vault.KindShare:
		return errors.New(`this is a share: choose "Restore from shares" in the Decrypt menu`)
	case vault.KindKeyFile:
		if m != modeKeyFile {
			u.Warn("This vault was created with a key file - switching to seed phrase + key file.")
			m = modeKeyFile
		}
	case vault.KindPhrase:
		if m == modeKeyFile {
			u.Warn("This vault was created without a key file - switching to seed phrase.")
			m = modePhrase
		}
	}
	u.Success("Vault loaded (" + vault.KindOf(blob).String() + ")")
	return a.openVault(opts, blob, m, 2)
}

// openVault asks for the key file (if needed) and the seed phrase starting
// at the given step number, decrypts and delivers the text.
func (a *app) openVault(opts options, blob []byte, m mode, step int) error {
	u := a.ui
	total := step
	if m == modeKeyFile {
		total++
	}

	var kf *vault.KeyFile
	if m == modeKeyFile {
		u.Step(step, total, "Key file")
		var err error
		if kf, err = a.obtainKeyFile(opts.keyFile, false); err != nil {
			return err
		}
		defer kf.Destroy()
		step++
	}

	u.Step(step, total, "Seed phrase")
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
		if kf != nil {
			plain, err = vault.DecryptWithKeyFile(blob, pass.Bytes(), kf)
		} else {
			plain, err = vault.Decrypt(blob, pass.Bytes())
		}
		spin.Stop()
		pass.Destroy()
		if err == nil {
			break
		}
		retryable := errors.Is(err, vault.ErrDecrypt) || errors.Is(err, vault.ErrDecryptKeyFile)
		if !retryable || !a.interactive || attempt >= maxDecryptAttempts {
			return err
		}
		u.Error(fmt.Sprintf("Wrong secret (attempt %d of %d), try again.", attempt, maxDecryptAttempts))
	}
	defer plain.Destroy()
	u.Success("Decrypted")
	return a.deliverPlaintext(opts, plain.Bytes())
}

// restoreShares collects shares until enough are present, then restores
// the text. initial holds shares already read from -in files.
func (a *app) restoreShares(opts options, initial [][]byte) error {
	u := a.ui
	var shares [][]byte
	var infos []vault.ShareInfo

	add := func(blob []byte) error {
		info, err := vault.InspectShare(blob)
		if err != nil {
			return err
		}
		if len(infos) > 0 && !info.SameSet(infos[0]) {
			return vault.ErrMixedShares
		}
		for _, have := range infos {
			if have.Index == info.Index {
				return vault.ErrDuplicateShare
			}
		}
		shares = append(shares, blob)
		infos = append(infos, info)
		u.Success(fmt.Sprintf("Share %d of %d added - %d of %d needed", info.Index, info.Count, len(shares), info.Threshold))
		return nil
	}

	for _, b := range initial {
		if err := add(b); err != nil {
			if !a.interactive {
				return err
			}
			u.Error(err.Error())
		}
	}

	for len(infos) == 0 || len(shares) < infos[0].Threshold {
		if !a.interactive {
			if len(infos) == 0 {
				return vault.ErrNothingToDecrypt
			}
			return fmt.Errorf("%w: have %d of %d", vault.ErrNotEnoughShares, len(shares), infos[0].Threshold)
		}
		u.Println()
		if len(infos) == 0 {
			u.Info("Paste a share (one or several at once).")
		} else {
			u.Info(fmt.Sprintf("Paste the next share (%d more needed).", infos[0].Threshold-len(shares)))
		}
		raw, err := a.readArmored("share")
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return errors.New("cancelled: not enough shares")
		}
		blobs, err := vault.DearmorAll(raw)
		if err != nil {
			u.Error(err.Error())
			continue
		}
		for _, b := range blobs {
			if err := add(b); err != nil {
				u.Error(err.Error())
			}
		}
	}

	plain, err := vault.Combine(shares)
	if err != nil {
		return err
	}
	defer plain.Destroy()
	u.Success("Text restored from shares")
	return a.deliverPlaintext(opts, plain.Bytes())
}

func (a *app) deliverPlaintext(opts options, plain []byte) error {
	u := a.ui
	if opts.out != "" {
		if err := writeFile(opts.out, plain, opts.force); err != nil {
			return err
		}
		u.Success("Decrypted text saved to " + opts.out)
	} else {
		u.Println()
		u.Rule("DECRYPTED TEXT")
		if _, err := os.Stdout.Write(plain); err != nil {
			return err
		}
		if len(plain) == 0 || plain[len(plain)-1] != '\n' {
			fmt.Fprintln(os.Stdout)
		}
		u.Rule("")
	}
	if opts.copy {
		return a.copyAndWait(plain)
	}
	if !a.tuiMode {
		return nil
	}

	u.Warn("Make sure nobody can see your screen.")
	items := []tui.Item{
		{Label: "Clear screen and go back", Hint: "wipes the text from the terminal"},
		{Label: "Copy to clipboard", Hint: "cleared after 30 s"},
		{Label: "Save to file", Hint: "stores the text UNENCRYPTED"},
	}
	for {
		choice, err := u.Select("What next?", items)
		if err != nil || choice == 0 {
			break
		}
		var actErr error
		switch choice {
		case 1:
			actErr = a.copyToClipboard(plain)
		case 2:
			actErr = a.saveInteractive(plain, defaultName("decrypted", "txt"))
		}
		if actErr != nil {
			u.Error(actErr.Error())
		}
	}
	u.Clear()
	return nil
}

// ---------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------

// obtainKeyFile loads a key file from path, or asks for one. With
// allowCreate the user may also create a new random key file.
func (a *app) obtainKeyFile(path string, allowCreate bool) (*vault.KeyFile, error) {
	u := a.ui
	if path != "" {
		kf, err := openKeyFile(path)
		if err != nil {
			return nil, err
		}
		u.Success("Key file loaded: " + path)
		return kf, nil
	}
	if !a.interactive {
		return nil, errors.New("a key file is required: use -keyfile FILE")
	}
	u.Hint("Any file can be a key file: a photo, a document, random bytes.")
	u.Hint("It must stay byte-for-byte identical. Keep a backup copy.")
	if allowCreate && a.tuiMode {
		choice, err := u.Select("Key file", []tui.Item{
			{Label: "Use an existing file", Hint: "any file that will never change"},
			{Label: "Create a new random key file", Hint: "512 random bits"},
		})
		if err != nil {
			return nil, err
		}
		if choice == 1 {
			return a.createKeyFile("")
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		u.Prompt("Path to the key file (or drag & drop it here): ")
		line, err := a.readLine()
		if err != nil {
			return nil, err
		}
		p := cleanPath(line)
		if p == "" {
			continue
		}
		kf, err := openKeyFile(p)
		if err != nil {
			u.Error(err.Error())
			continue
		}
		u.Success("Key file loaded: " + p)
		return kf, nil
	}
	return nil, errors.New("no key file given")
}

// createKeyFile writes a new random key file (never overwriting one) and
// returns it loaded.
func (a *app) createKeyFile(path string) (*vault.KeyFile, error) {
	u := a.ui
	if path == "" {
		def := defaultName("best-encryption", "key")
		u.Prompt(fmt.Sprintf("Save the new key file as [%s]: ", def))
		line, err := a.readLine()
		if err != nil {
			return nil, err
		}
		if path = cleanPath(line); path == "" {
			path = def
		}
	}
	data, err := vault.GenerateKeyFile()
	if err != nil {
		return nil, err
	}
	defer securemem.Wipe(data)
	if err := writeFile(path, data, false); err != nil {
		return nil, err
	}
	kf, err := vault.NewKeyFile(data)
	if err != nil {
		return nil, err
	}
	u.Success("Key file created: " + path)
	u.Warn("Back it up. Without this exact file the vault cannot be opened.")
	return kf, nil
}

func (a *app) createKeyFileScreen() error {
	a.screen("Create a key file")
	a.ui.Hint("A key file is a second secret for the seed phrase + key file type.")
	a.ui.Println()
	kf, err := a.createKeyFile("")
	if err != nil {
		return err
	}
	kf.Destroy()
	a.ui.WaitKey("Press any key to return to the menu...")
	return nil
}

func (a *app) keygen(opts options) error {
	if opts.out == "" {
		return errors.New("keygen needs -out FILE")
	}
	data, err := vault.GenerateKeyFile()
	if err != nil {
		return err
	}
	defer securemem.Wipe(data)
	if err := writeFile(opts.out, data, opts.force); err != nil {
		return err
	}
	a.ui.Success("Key file created: " + opts.out)
	a.ui.Warn("Back it up. Without this exact file the vault cannot be opened.")
	return nil
}

// ---------------------------------------------------------------------------
// QR codes, clipboard, saving
// ---------------------------------------------------------------------------

func (a *app) showQR(text, title string) {
	u := a.ui
	lines, err := qrcode.Terminal(text)
	if err != nil {
		u.Error(err.Error())
		return
	}
	u.Println()
	u.Rule(strings.ToUpper(title) + " - QR CODE")
	u.QR(lines)
	if !u.Colors() {
		u.Warn("Colors are off: on a light terminal background the code may not scan.")
	}
}

func (a *app) saveQR(text, def string) error {
	png, err := qrcode.PNG(text)
	if err != nil {
		return err
	}
	return a.saveInteractive(png, def)
}

func (a *app) copyToClipboard(data []byte) error {
	if _, err := clipboard.Copy(data, clipboard.DefaultTimeout); err != nil {
		return err
	}
	a.ui.Success("Copied. The clipboard is cleared in 30 s or when the program exits.")
	return nil
}

// copyAndWait copies data and keeps the program running until the user
// presses Enter or the timeout clears the clipboard.
func (a *app) copyAndWait(data []byte) error {
	g, err := clipboard.Copy(data, clipboard.DefaultTimeout)
	if err != nil {
		return err
	}
	a.ui.Success("Copied to the clipboard.")
	a.ui.Prompt("Press Enter to clear it now (cleared automatically in 30 s): ")
	_, _ = a.readLine()
	g.Clear()
	a.ui.Success("Clipboard cleared.")
	return nil
}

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
