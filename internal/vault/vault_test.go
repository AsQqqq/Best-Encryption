package vault

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// testParams keep Argon2id fast in tests; real vaults use DefaultParams.
var testParams = Params{Time: 1, MemoryKiB: minMemoryKiB, Threads: 1}

const (
	words12 = "abandon ability able about above absent absorb abstract absurd abuse access accident"
	words24 = words12 + " account accuse achieve acid acoustic acquire across act action actor actress actual"
)

func mustEncrypt(t *testing.T, plain, pass string) []byte {
	t.Helper()
	blob, err := Encrypt([]byte(plain), []byte(pass), testParams)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return blob
}

func mustKeyFile(t *testing.T, data string) *KeyFile {
	t.Helper()
	kf, err := NewKeyFile([]byte(data))
	if err != nil {
		t.Fatalf("NewKeyFile: %v", err)
	}
	t.Cleanup(kf.Destroy)
	return kf
}

func TestPhraseRoundTrip(t *testing.T) {
	blob := mustEncrypt(t, words24, "correct horse battery staple")
	if KindOf(blob) != KindPhrase {
		t.Fatalf("kind = %v, want phrase", KindOf(blob))
	}
	plain, err := Decrypt(blob, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	defer plain.Destroy()
	if string(plain.Bytes()) != words24 {
		t.Fatalf("got %q", plain.Bytes())
	}
}

func TestWrongPhrase(t *testing.T) {
	blob := mustEncrypt(t, words12, "right phrase")
	if _, err := Decrypt(blob, []byte("wrong phrase")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestEmptyInputs(t *testing.T) {
	if _, err := Encrypt(nil, []byte("p"), testParams); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("empty text: err = %v", err)
	}
	if _, err := Encrypt([]byte("x"), nil, testParams); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("empty phrase: err = %v", err)
	}
}

func TestTamperDetected(t *testing.T) {
	blob := mustEncrypt(t, words12, "phrase")
	// Salt, nonce and ciphertext bytes. Parameter bytes are covered by
	// validation and authentication as well, but may fail differently.
	for _, i := range []int{magicSize + 9, vaultHeaderSize - 1, vaultHeaderSize, len(blob) - 1} {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		if _, err := Decrypt(bad, []byte("phrase")); err == nil {
			t.Fatalf("modified byte %d was not detected", i)
		}
	}
}

func TestPaddingHidesLength(t *testing.T) {
	a := mustEncrypt(t, words12, "phrase")
	b := mustEncrypt(t, words24, "phrase")
	if len(a) != len(b) {
		t.Fatalf("12 and 24 words give different sizes: %d vs %d", len(a), len(b))
	}
}

// "й" typed precomposed (NFC) and decomposed (NFD) must give the same key.
func TestUnicodeNormalization(t *testing.T) {
	nfc := "ключ й ё"
	nfd := "ключ й ё"
	if nfc == nfd {
		t.Fatal("test strings must differ in bytes")
	}
	blob := mustEncrypt(t, words12, nfd)
	plain, err := Decrypt(blob, []byte(nfc))
	if err != nil {
		t.Fatalf("NFC phrase could not open NFD-encrypted vault: %v", err)
	}
	plain.Destroy()

	blob = mustEncrypt(t, words12, nfc)
	plain, err = Decrypt(blob, []byte(nfd))
	if err != nil {
		t.Fatalf("NFD phrase could not open NFC-encrypted vault: %v", err)
	}
	plain.Destroy()
}

// Vaults made before normalization used the raw bytes of the phrase.
func TestPreNormalizationVault(t *testing.T) {
	nfd := "й"
	blob, err := sealVault(magicPhrase, []byte(words12), []byte(nfd), nil, testParams, false)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Decrypt(blob, []byte(nfd))
	if err != nil {
		t.Fatalf("old non-normalized vault does not open: %v", err)
	}
	plain.Destroy()
}

func TestLegacyMagic(t *testing.T) {
	blob, err := sealVault(magicLegacy, []byte(words12), []byte("phrase"), nil, testParams, true)
	if err != nil {
		t.Fatal(err)
	}
	if KindOf(blob) != KindPhrase {
		t.Fatalf("legacy kind = %v", KindOf(blob))
	}
	armored := strings.ReplaceAll(Armor(blob), labelVault, "CRYPTOBUILD VAULT")
	decoded, err := Dearmor([]byte(armored))
	if err != nil {
		t.Fatalf("legacy armor: %v", err)
	}
	plain, err := Decrypt(decoded, []byte("phrase"))
	if err != nil {
		t.Fatalf("legacy vault: %v", err)
	}
	plain.Destroy()
}

func TestKeyFileVault(t *testing.T) {
	kf := mustKeyFile(t, "key file content")
	blob, err := EncryptWithKeyFile([]byte(words12), []byte("phrase"), kf, testParams)
	if err != nil {
		t.Fatal(err)
	}
	if KindOf(blob) != KindKeyFile {
		t.Fatalf("kind = %v", KindOf(blob))
	}

	// Streaming reader must produce the same key file digest.
	streamed, err := ReadKeyFile(strings.NewReader("key file content"))
	if err != nil {
		t.Fatal(err)
	}
	defer streamed.Destroy()
	plain, err := DecryptWithKeyFile(blob, []byte("phrase"), streamed)
	if err != nil {
		t.Fatalf("DecryptWithKeyFile: %v", err)
	}
	if string(plain.Bytes()) != words12 {
		t.Fatalf("got %q", plain.Bytes())
	}
	plain.Destroy()

	if _, err := DecryptWithKeyFile(blob, []byte("phrase"), mustKeyFile(t, "other file")); !errors.Is(err, ErrDecryptKeyFile) {
		t.Fatalf("wrong key file: err = %v", err)
	}
	if _, err := DecryptWithKeyFile(blob, []byte("wrong"), kf); !errors.Is(err, ErrDecryptKeyFile) {
		t.Fatalf("wrong phrase: err = %v", err)
	}
	if _, err := Decrypt(blob, []byte("phrase")); !errors.Is(err, ErrKeyFileRequired) {
		t.Fatalf("without key file: err = %v", err)
	}

	phraseOnly := mustEncrypt(t, words12, "phrase")
	if _, err := DecryptWithKeyFile(phraseOnly, []byte("phrase"), kf); !errors.Is(err, ErrKeyFileNotUsed) {
		t.Fatalf("key file on phrase vault: err = %v", err)
	}
}

func TestEmptyKeyFile(t *testing.T) {
	if _, err := NewKeyFile(nil); !errors.Is(err, ErrEmptyKeyFile) {
		t.Fatalf("err = %v", err)
	}
	if _, err := ReadKeyFile(strings.NewReader("")); !errors.Is(err, ErrEmptyKeyFile) {
		t.Fatalf("err = %v", err)
	}
}

func TestGenerateKeyFile(t *testing.T) {
	a, err := GenerateKeyFile()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateKeyFile()
	if len(a) != GeneratedKeyFileSize || bytes.Equal(a, b) {
		t.Fatal("generated key files must be random and of fixed size")
	}
}

func TestPeekParams(t *testing.T) {
	blob := mustEncrypt(t, words12, "phrase")
	p, err := PeekParams(blob)
	if err != nil || p != testParams {
		t.Fatalf("PeekParams = %+v, %v", p, err)
	}
}

// ---------------------------------------------------------------------------
// Armor
// ---------------------------------------------------------------------------

func TestArmorRoundTrip(t *testing.T) {
	blob := mustEncrypt(t, words12, "phrase")
	armored := Armor(blob)
	if !strings.HasPrefix(armored, "-----BEGIN BEST ENCRYPTION VAULT-----\n") {
		t.Fatalf("unexpected armor header: %q", armored[:40])
	}
	// Messengers and editors add spaces, CRLF and indentation.
	messy := "  " + strings.ReplaceAll(armored, "\n", " \r\n   ")
	got, err := Dearmor([]byte(messy))
	if err != nil {
		t.Fatalf("Dearmor: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("armor round trip changed the data")
	}
	// Bare base64 without armor lines is accepted too.
	lines := strings.Split(strings.TrimSpace(armored), "\n")
	bare := strings.Join(lines[1:len(lines)-1], "\n")
	if got, err := Dearmor([]byte(bare)); err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("bare base64: %v", err)
	}
}

func TestArmorEndLine(t *testing.T) {
	for _, l := range []string{"-----END BEST ENCRYPTION VAULT-----", " -----END BEST ENCRYPTION SHARE----- ", "-----END CRYPTOBUILD VAULT-----"} {
		if !IsArmorEnd([]byte(l)) {
			t.Fatalf("%q not recognized as end line", l)
		}
	}
	if IsArmorEnd([]byte("abc")) {
		t.Fatal("plain text recognized as end line")
	}
}

func TestDearmorErrors(t *testing.T) {
	if _, err := Dearmor([]byte("hello world")); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := Dearmor(nil); !errors.Is(err, ErrNothingToDecrypt) {
		t.Fatalf("empty input: err = %v", err)
	}
	shares, err := Split([]byte(words12), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	two := Armor(shares[0]) + Armor(shares[1])
	if _, err := Dearmor([]byte(two)); !errors.Is(err, ErrMultipleBlocks) {
		t.Fatalf("two blocks: err = %v", err)
	}
}

// ---------------------------------------------------------------------------
// Shamir and shares
// ---------------------------------------------------------------------------

func TestGFInverse(t *testing.T) {
	for a := 1; a < 256; a++ {
		if got := gfMul(byte(a), gfInv(byte(a))); got != 1 {
			t.Fatalf("a=%d: a * inv(a) = %d", a, got)
		}
	}
	if gfMul(0x57, 0x83) != 0xc1 { // example from FIPS-197
		t.Fatal("gfMul does not match the AES field")
	}
}

// subsets returns all index subsets of size k from 0..n-1.
func subsets(n, k int) [][]int {
	var out [][]int
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			out = append(out, append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
	return out
}

func TestSplitCombineAllSubsets(t *testing.T) {
	for _, tc := range []struct{ k, n int }{{2, 2}, {2, 3}, {3, 5}, {4, 7}} {
		shares, err := Split([]byte(words24), tc.k, tc.n)
		if err != nil {
			t.Fatalf("Split %d of %d: %v", tc.k, tc.n, err)
		}
		for size := tc.k; size <= tc.n; size++ {
			for _, set := range subsets(tc.n, size) {
				picked := make([][]byte, len(set))
				for i, idx := range set {
					picked[i] = shares[idx]
				}
				plain, err := Combine(picked)
				if err != nil {
					t.Fatalf("%d of %d, shares %v: %v", tc.k, tc.n, set, err)
				}
				if string(plain.Bytes()) != words24 {
					t.Fatalf("%d of %d, shares %v: wrong text", tc.k, tc.n, set)
				}
				plain.Destroy()
			}
		}
		for _, set := range subsets(tc.n, tc.k-1) {
			picked := make([][]byte, len(set))
			for i, idx := range set {
				picked[i] = shares[idx]
			}
			if _, err := Combine(picked); !errors.Is(err, ErrNotEnoughShares) {
				t.Fatalf("%d of %d with %d shares: err = %v", tc.k, tc.n, len(set), err)
			}
		}
	}
}

func TestShareErrors(t *testing.T) {
	a, _ := Split([]byte(words12), 2, 3)
	b, _ := Split([]byte(words12), 2, 3)

	if _, err := Combine([][]byte{a[0], b[1]}); !errors.Is(err, ErrMixedShares) {
		t.Fatalf("mixed: err = %v", err)
	}
	if _, err := Combine([][]byte{a[0], a[0]}); !errors.Is(err, ErrDuplicateShare) {
		t.Fatalf("duplicate: err = %v", err)
	}

	// A damaged key share is detected by authentication.
	bad := bytes.Clone(a[1])
	bad[shareHeaderSize-1] ^= 0x01
	if _, err := Combine([][]byte{a[0], bad}); !errors.Is(err, ErrSharesCorrupted) {
		t.Fatalf("damaged key share: err = %v", err)
	}

	// Damaged ciphertext in all shares is detected too.
	c0, c1 := bytes.Clone(a[0]), bytes.Clone(a[1])
	c0[len(c0)-1] ^= 0x01
	c1[len(c1)-1] ^= 0x01
	if _, err := Combine([][]byte{c0, c1}); !errors.Is(err, ErrSharesCorrupted) {
		t.Fatalf("damaged ciphertext: err = %v", err)
	}

	for _, tc := range []struct{ k, n int }{{1, 3}, {4, 3}, {2, 1}, {2, MaxShares + 1}} {
		if _, err := Split([]byte("x"), tc.k, tc.n); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("Split(%d, %d): err = %v", tc.k, tc.n, err)
		}
	}
}

func TestInspectShare(t *testing.T) {
	shares, _ := Split([]byte(words12), 3, 5)
	for i, s := range shares {
		info, err := InspectShare(s)
		if err != nil {
			t.Fatal(err)
		}
		if info.Threshold != 3 || info.Count != 5 || info.Index != i+1 {
			t.Fatalf("share %d: %+v", i, info)
		}
	}
	vaultBlob := mustEncrypt(t, words12, "phrase")
	if _, err := InspectShare(vaultBlob); !errors.Is(err, ErrNotAShare) {
		t.Fatalf("vault as share: err = %v", err)
	}
	if _, err := Decrypt(shares[0], []byte("phrase")); !errors.Is(err, ErrNotAVault) {
		t.Fatalf("share as vault: err = %v", err)
	}
	if Armor(shares[0])[:37] != "-----BEGIN BEST ENCRYPTION SHARE-----" {
		t.Fatal("shares must use the SHARE armor label")
	}
}

func TestDearmorAllShares(t *testing.T) {
	shares, _ := Split([]byte(words12), 2, 3)
	text := "notes\n" + Armor(shares[2]) + "\nsome words\n" + Armor(shares[0])
	blobs, err := DearmorAll([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(blobs) != 2 || !bytes.Equal(blobs[0], shares[2]) || !bytes.Equal(blobs[1], shares[0]) {
		t.Fatal("DearmorAll did not return both shares in order")
	}
}
