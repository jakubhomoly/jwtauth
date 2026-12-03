package jwtauth

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// keyset signs and verifies tokens with the configured algorithm.
type keyset struct {
	method    jwt.SigningMethod
	signKey   any
	verifyKey any
}

// loadKeys builds the keyset for cfg's algorithm, and checks that the private
// and public keys belong together.
func loadKeys[T any](cfg Config[T]) (keyset, error) {
	return keyset{}, errors.New("jwtauth: loadKeys is not implemented")
}
