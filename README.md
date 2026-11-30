# Best Encryption

Encrypt seed words (or any text) with a seed phrase of your choice. Fully offline, single binary, macOS / Linux / Windows.

Without the exact seed phrase a vault cannot be decrypted — even with full knowledge of this source code.

| | |
| --- | --- |
| 💻 Desktop app | [github.com/AsQqqq/Best-Encryption](https://github.com/AsQqqq/Best-Encryption) |
| 🔐 Try the bot in Telegram | [@best_encryption_bot](https://t.me/best_encryption_bot) |
| 🤖 Telegram bot source | [github.com/AsQqqq/Best-Encryption-Bot](https://github.com/AsQqqq/Best-Encryption-Bot) |
| 👨‍💻 Developer | [@danilka_pikaso](https://t.me/danilka_pikaso) |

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

Interactive terminal UI (arrow keys, masked seed input, strength meter):

```bash
./bestencryption
```

Scriptable mode:

```bash
./bestencryption encrypt -out wallet.vault          # paste text, then enter the seed phrase twice
./bestencryption decrypt -in wallet.vault           # enter the seed phrase, text is printed
./bestencryption decrypt -in wallet.vault -out words.txt
./bestencryption version
```

| Flag | Meaning |
| --- | --- |
| `-in FILE` | read input from a file instead of pasting |
| `-out FILE` | write the result to a file (permissions `0600`) |
| `-force` | overwrite an existing `-out` file |

`NO_COLOR=1` disables colors and the arrow-key menu.

## How it works

- **Key:** Argon2id (256 MiB memory, 4 passes, random 32-byte salt) turns the seed phrase into a 256-bit key.
- **Encryption:** XChaCha20-Poly1305. A wrong phrase or a modified vault is detected; nothing is revealed.
- **Padding:** text is padded to 256-byte blocks, so 12 and 24 words look the same.
- **Memory:** secrets are kept in locked memory (C++ layer), wiped after use; core dumps are disabled.
- **Self-check:** every new vault is decrypted once before it is shown to you.

Vaults are plain text (`BEGIN/END BEST ENCRYPTION VAULT`), safe to store anywhere. They are fully compatible with [Best Encryption Bot](https://github.com/AsQqqq/Best-Encryption-Bot).

> ⚠️ All security is in your seed phrase. Use a long, unique one (5+ random words). If you forget it, the data is gone — there is no recovery.

## Build from source

Requires Go 1.24+ and a C++ compiler.

```bash
make native                  # current machine
make macos                   # on macOS: universal binary (Xcode CLT)
make windows                 # needs: brew install mingw-w64
make linux                   # needs: brew install zig
```

Output goes to `dist/`.

## Releases

Every push to `main` builds all platforms via GitHub Actions and publishes a release (`v1.0.<run>`) automatically — see `.github/workflows/release.yml`.

## License

[MIT](LICENSE) · made by [@danilka_pikaso](https://t.me/danilka_pikaso)
