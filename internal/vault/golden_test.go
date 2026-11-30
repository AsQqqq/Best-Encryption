package vault

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// Golden vectors freeze the container formats: vaults and shares created
// once are stored in testdata/golden.json and must always decrypt to the
// same text. If a code change breaks old vaults, this test fails.
//
// Create the file once (and commit it):
//
//	go test ./internal/vault -run TestGolden -update
//
// Never regenerate it to make a failing test pass: a failure means existing
// user vaults would no longer open.

var update = flag.Bool("update", false, "create testdata/golden.json")

const goldenPath = "testdata/golden.json"

type goldenCase struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Plaintext  string   `json:"plaintext"`
	Passphrase string   `json:"passphrase,omitempty"`
	KeyFileHex string   `json:"key_file_hex,omitempty"`
	Armored    []string `json:"armored"`
}

func TestGolden(t *testing.T) {
	if *update {
		writeGolden(t)
	}
	data, err := os.ReadFile(goldenPath)
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s is missing; create it once with: go test ./internal/vault -run TestGolden -update", goldenPath)
	}
	if err != nil {
		t.Fatal(err)
	}
	var cases []goldenCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no golden cases")
	}

	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var blobs [][]byte
			for _, a := range c.Armored {
				b, err := Dearmor([]byte(a))
				if err != nil {
					t.Fatalf("Dearmor: %v", err)
				}
				blobs = append(blobs, b)
			}
			switch c.Kind {
			case "phrase":
				plain, err := Decrypt(blobs[0], []byte(c.Passphrase))
				checkGolden(t, c, plain, err)
			case "keyfile":
				raw, err := hex.DecodeString(c.KeyFileHex)
				if err != nil {
					t.Fatal(err)
				}
				kf := mustKeyFile(t, string(raw))
				plain, err := DecryptWithKeyFile(blobs[0], []byte(c.Passphrase), kf)
				checkGolden(t, c, plain, err)
			case "shares":
				// Every pair of a 2-of-3 split must restore the text.
				for _, set := range subsets(len(blobs), 2) {
					plain, err := Combine([][]byte{blobs[set[0]], blobs[set[1]]})
					checkGolden(t, c, plain, err)
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}

func checkGolden(t *testing.T, c goldenCase, plain interface {
	Bytes() []byte
	Destroy()
}, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", c.Name, err)
	}
	defer plain.Destroy()
	if string(plain.Bytes()) != c.Plaintext {
		t.Fatalf("%s: got %q, want %q", c.Name, plain.Bytes(), c.Plaintext)
	}
}

func writeGolden(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(goldenPath); err == nil {
		t.Fatalf("%s already exists; golden vectors are never regenerated", goldenPath)
	}
	keyFile := []byte("best-encryption golden key file")
	kf := mustKeyFile(t, string(keyFile))

	phraseBlob, err := Encrypt([]byte(words24), []byte("golden phrase ёлка й"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	keyFileBlob, err := EncryptWithKeyFile([]byte(words12), []byte("golden phrase"), kf, testParams)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := Split([]byte("golden shares text"), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	var armoredShares []string
	for _, s := range shares {
		armoredShares = append(armoredShares, Armor(s))
	}

	cases := []goldenCase{
		{Name: "phrase", Kind: "phrase", Plaintext: words24, Passphrase: "golden phrase ёлка й", Armored: []string{Armor(phraseBlob)}},
		{Name: "keyfile", Kind: "keyfile", Plaintext: words12, Passphrase: "golden phrase", KeyFileHex: hex.EncodeToString(keyFile), Armored: []string{Armor(keyFileBlob)}},
		{Name: "shares-2-of-3", Kind: "shares", Plaintext: "golden shares text", Armored: armoredShares},
	}
	data, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goldenPath, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", goldenPath)
}
