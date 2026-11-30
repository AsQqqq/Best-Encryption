# Best Encryption

Encrypt seed words (or any text) with a secret only you hold. Fully offline, single binary, macOS / Linux / Windows.

Without the exact secret a vault cannot be decrypted — even with full knowledge of this source code.

| | |
| --- | --- |
| Desktop app | [github.com/AsQqqq/Best-Encryption](https://github.com/AsQqqq/Best-Encryption) |
| Try the bot in Telegram | [@best_encryption_bot](https://t.me/best_encryption_bot) |
| Telegram bot source | [github.com/AsQqqq/Best-Encryption-Bot](https://github.com/AsQqqq/Best-Encryption-Bot) |
| Developer | [@danilka_pikaso](https://t.me/danilka_pikaso) |

## Encryption types

| Type | To decrypt you need | Use it when |
| --- | --- | --- |
| **Seed phrase** | the phrase | one memorable secret is enough |
| **Seed phrase + key file** | the phrase **and** the file | you want two independent secrets (something you know + something you have) |
| **Split into shares** (Shamir) | any **K of N** shares | no single place should hold everything; losing some shares is survivable |

Every result can be saved as a file, copied to the clipboard (cleared after 30 s) and shown or saved as a **QR code** for paper backups.

## Download

Get the latest build from [**Releases**](https://github.com/AsQqqq/Best-Encryption/releases/latest):

| System | File |
| --- | --- |
| macOS (Apple Silicon + Intel) | `bestencryption-macos-universal.tar.gz` |
| Linux x64 / arm64 | `bestencryption-linux-amd64.tar.gz` / `bestencryption-linux-arm64.tar.gz` |
| Windows x64 | `bestencryption-windows-amd64.zip` |

Verify the download with `SHA256SUMS.txt`.

The binaries are not code-signed:

- **macOS:** run `xattr -d com.apple.quarantine ./bestencryption` once, or allow it in *System Settings → Privacy & Security*.
- **Windows:** in the SmartScreen dialog choose *More info → Run anyway*.

## Usage

Interactive terminal UI (arrow keys, masked seed input, strength meter, QR codes):

```bash
./bestencryption
```

Scriptable mode:

```bash
# seed phrase
./bestencryption encrypt -out wallet.vault -qr wallet.png
./bestencryption decrypt -in wallet.vault

# seed phrase + key file
./bestencryption keygen -out my.key
./bestencryption encrypt -mode keyfile -keyfile my.key -out wallet.vault
./bestencryption decrypt -in wallet.vault -keyfile my.key

# split into 5 shares, any 3 restore
./bestencryption encrypt -mode split -shares 5 -threshold 3 -out wallet
./bestencryption decrypt -in wallet-1-of-5.share -in wallet-3-of-5.share -in wallet-4-of-5.share
```

Decryption detects the type automatically.

| Flag | Meaning |
| --- | --- |
| `-mode TYPE` | encrypt: `phrase` (default), `keyfile` or `split` |
| `-in FILE` | read input from a file; decrypt: repeat for several shares |
| `-out FILE` | write the result (permissions `0600`); split: `FILE-1-of-N.share`, ... |
| `-keyfile FILE` | key file for the `keyfile` type |
| `-shares N` / `-threshold K` | split: create N shares, any K restore (2 ≤ K ≤ N ≤ 16) |
| `-qr FILE.png` | encrypt: also save the result as a QR code image |
| `-copy` | copy the result to the clipboard, cleared after 30 s |
| `-force` | overwrite existing output files |

`NO_COLOR=1` disables colors and the arrow-key menu. On Linux the clipboard needs `wl-clipboard`, `xclip` or `xsel`.

## How it works

- **Seed phrase:** Argon2id (256 MiB memory, 4 passes, random 32-byte salt) turns the phrase into a 256-bit key. The phrase is normalized to Unicode NFC first, so the same phrase typed on any system gives the same key.
- **Key file:** the key is HKDF-SHA256 over the Argon2id output and the SHA-256 of the file. Any file works, but it must stay byte-for-byte identical.
- **Shares:** the text is encrypted with a random key that is split with Shamir's secret sharing over GF(2^8). Fewer than K shares reveal nothing.
- **Encryption:** XChaCha20-Poly1305. A wrong secret or modified data is detected; nothing is revealed.
- **Padding:** text is padded to 256-byte blocks, so 12 and 24 words look the same.
- **Memory:** secrets are kept in locked memory (C++ layer) and wiped after use; core dumps are disabled. On Windows copied secrets are excluded from clipboard history and cloud sync.
- **Self-check:** every new vault or set of shares is verified before it is shown to you.

The full byte-level specification is in [FORMAT.md](FORMAT.md): anyone can decrypt a vault without this program. Vaults are fully compatible with [Best Encryption Bot](https://github.com/AsQqqq/Best-Encryption-Bot).

> ⚠️ All security is in your secrets. Use a long, unique seed phrase (5+ random words) and keep backups of key files and shares. Lose them and the data is gone — there is no recovery.

## Build from source

Requires Go 1.26+ and a C++ compiler.

```bash
make native                  # current machine
make macos                   # on macOS: universal binary (Xcode CLT)
make windows                 # needs: brew install mingw-w64
make linux                   # needs: brew install zig
```

Output goes to `dist/`.

## Tests

```bash
go test ./...
```

Golden vectors in `internal/vault/testdata/golden.json` freeze the format: vaults created once must always decrypt. Never regenerate them to make a test pass.

## Releases

Every push to `main` runs the tests, builds all platforms via GitHub Actions and publishes a release (`v1.0.<run>`) automatically — see `.github/workflows/release.yml`. Pull requests and Dependabot updates are tested by `.github/workflows/ci.yml`.

## License

[MIT](LICENSE) · made by [@danilka_pikaso](https://t.me/danilka_pikaso)
