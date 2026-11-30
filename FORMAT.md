# Best Encryption container format

This document specifies everything needed to decrypt Best Encryption vaults and shares without this program. The format is frozen by golden test vectors (`internal/vault/testdata/golden.json`); any change that breaks existing containers fails the tests.

All integers are big-endian. `||` means concatenation.

## Algorithms

| Purpose | Algorithm |
| --- | --- |
| Key derivation from a seed phrase | Argon2id (RFC 9106), 32-byte output |
| Key file mixing | SHA-256 of the file, HKDF-SHA256 (RFC 5869) |
| Encryption | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) |
| Secret sharing | Shamir over GF(2^8), polynomial x^8 + x^4 + x^3 + x + 1 |
| Text encoding | Base64 (RFC 4648, standard alphabet, with padding) |

## Seed phrase normalization

Before key derivation the seed phrase (UTF-8) is normalized to **Unicode NFC**. A decryptor must try the NFC form first; if that fails and the phrase as entered differs from its NFC form, it must also try the phrase unchanged (vaults created before normalization was introduced used the raw bytes).

## Payload (all container types)

The plaintext is framed and padded before encryption:

```
framed = length (4 bytes) || plaintext || zero bytes
```

`length` is the plaintext length in bytes. Zero padding extends `framed` to a multiple of 256 bytes. After decryption, `length` must not exceed `len(framed) - 4`.

```
payload = XChaCha20-Poly1305-Seal(key, nonce, framed, associated data)
```

The payload is the ciphertext followed by the 16-byte authentication tag.

## Seed phrase vault (`BEV1`)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `BEV1` (ASCII). Vaults made before the rename use `CBV1`; read them the same way |
| 4 | 4 | Argon2id time (iterations) |
| 8 | 4 | Argon2id memory in KiB |
| 12 | 1 | Argon2id parallelism (threads) |
| 13 | 32 | salt |
| 45 | 24 | nonce |
| 69 | rest | payload |

```
key = Argon2id(password = NFC(phrase), salt, time, memory, threads, 32)
associated data = bytes 0..68 (the whole header)
```

Current defaults: time 4, memory 262144 KiB (256 MiB), threads 4. Accepted ranges: time 1..64, memory 8192..4194304 KiB, threads 1..64.

## Seed phrase + key file vault (`BEK1`)

The header layout is identical to `BEV1`, with magic `BEK1`.

```
k1  = Argon2id(password = NFC(phrase), salt, time, memory, threads, 32)
key = HKDF-SHA256(secret = k1 || SHA-256(key file), salt = salt,
                  info = "best-encryption/keyfile/v1", length = 32)
associated data = bytes 0..68
```

The key file is any non-empty file up to 64 MiB, used byte-for-byte. Generated key files are 64 random bytes.

## Shares (`BES1`)

A split creates a random 32-byte key, encrypts the text once, and splits the key with Shamir's secret sharing. Every share contains the full payload.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `BES1` |
| 4 | 16 | set ID (random, same in all shares of one split) |
| 20 | 1 | threshold K |
| 21 | 1 | count N (2..16) |
| 22 | 1 | index x of this share (1..N) |
| 23 | 24 | nonce (same in all shares) |
| 47 | 32 | key share: the 32 key bytes, each evaluated as y = f(x) |
| 79 | rest | payload (same in all shares) |

```
associated data = bytes 0..21 (magic || set ID || K || N)
```

**Splitting.** For each key byte `s`, choose K-1 random coefficients `c1..c(K-1)` and compute `f(x) = s + c1*x + ... + c(K-1)*x^(K-1)` in GF(2^8) for x = 1..N.

**Restoring.** Take K shares with equal set ID, K, N, nonce and payload, and distinct indices. For each key byte, Lagrange interpolation at 0:

```
s = sum over i of y_i * prod over j != i of x_j / (x_j XOR x_i)
```

Then decrypt the payload with the restored key. A wrong or mixed share makes authentication fail.

## Text armor

Containers are stored as Base64 with 64 characters per line between armor lines:

```
-----BEGIN BEST ENCRYPTION VAULT-----
...
-----END BEST ENCRYPTION VAULT-----
```

Shares use `BEST ENCRYPTION SHARE`. Older vaults may use `CRYPTOBUILD VAULT`. Readers ignore whitespace and line breaks and accept several blocks in one text. The container type is always taken from the magic bytes, never from the label.

QR codes contain exactly this armored text.
