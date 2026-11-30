package vault

import (
	"crypto/rand"
	"errors"
	"fmt"

	"bestencryption/internal/securemem"
)

// Shamir's secret sharing over GF(2^8) with the AES polynomial
// x^8 + x^4 + x^3 + x + 1. Every byte of the secret is split independently
// with its own random polynomial of degree k-1; share j is the polynomial
// evaluated at x = j (1..n). Any k shares recover the secret by Lagrange
// interpolation at x = 0; fewer than k reveal nothing about it.
//
// Field arithmetic is written without lookup tables or data-dependent
// branches, so its timing does not depend on secret values.

// gfMul multiplies two elements of GF(2^8) in constant time.
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= -(b & 1) & a
		carry := -(a >> 7)
		a = (a << 1) ^ (0x1b & carry)
		b >>= 1
	}
	return p
}

// gfInv returns the multiplicative inverse a^254 (a must not be zero).
func gfInv(a byte) byte {
	b := gfMul(a, a)   // a^2
	c := gfMul(a, b)   // a^3
	b = gfMul(c, c)    // a^6
	b = gfMul(b, b)    // a^12
	c = gfMul(b, c)    // a^15
	b = gfMul(b, b)    // a^24
	b = gfMul(b, b)    // a^48
	b = gfMul(b, c)    // a^63
	b = gfMul(b, b)    // a^126
	b = gfMul(a, b)    // a^127
	return gfMul(b, b) // a^254
}

// shamirSplit splits secret into n shares with threshold k. Share j (0-based)
// belongs to x = j+1. The returned shares are secret material; the caller
// must wipe them.
func shamirSplit(secret []byte, k, n int) ([][]byte, error) {
	if k < 2 || k > n || n > 255 {
		return nil, fmt.Errorf("invalid threshold %d of %d", k, n)
	}
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret))
	}
	coeffs := make([]byte, k-1)
	defer securemem.Wipe(coeffs)

	for i, s := range secret {
		if _, err := rand.Read(coeffs); err != nil {
			return nil, fmt.Errorf("random coefficients: %w", err)
		}
		for j := 0; j < n; j++ {
			x := byte(j + 1)
			// Horner: s + c0*x + c1*x^2 + ... + c(k-2)*x^(k-1)
			var y byte
			for c := len(coeffs) - 1; c >= 0; c-- {
				y = gfMul(y, x) ^ coeffs[c]
			}
			shares[j][i] = gfMul(y, x) ^ s
		}
	}
	return shares, nil
}

// shamirCombine recovers the secret from k points (xs[i], ys[i]). All x must
// be distinct and non-zero, all y the same length.
func shamirCombine(xs []byte, ys [][]byte) ([]byte, error) {
	if len(xs) < 2 || len(xs) != len(ys) {
		return nil, errors.New("shamir: need at least two points")
	}
	size := len(ys[0])
	out := make([]byte, size)
	for i := range xs {
		if xs[i] == 0 || len(ys[i]) != size {
			return nil, errors.New("shamir: invalid point")
		}
		// Lagrange basis polynomial at 0: prod x_j / (x_j - x_i), j != i.
		// Subtraction in GF(2^8) is XOR.
		var num, den byte = 1, 1
		for j := range xs {
			if j == i {
				continue
			}
			if xs[j] == xs[i] {
				return nil, errors.New("shamir: duplicate point")
			}
			num = gfMul(num, xs[j])
			den = gfMul(den, xs[j]^xs[i])
		}
		coef := gfMul(num, gfInv(den))
		for b := 0; b < size; b++ {
			out[b] ^= gfMul(ys[i][b], coef)
		}
	}
	return out, nil
}
