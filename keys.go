package jwtauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// keyset signs and verifies tokens with the configured algorithm.
type keyset struct {
	method    jwt.SigningMethod
	signKey   any
	verifyKey any
	// missing is why the keyset can't sign or verify, when JWT_SECRET is unset.
	missing error
}

// loadKeys builds the keyset for cfg's algorithm, and checks that the private
// and public keys belong together.
func loadKeys[T any](cfg Config[T]) (keyset, error) {
	method := jwt.GetSigningMethod(string(cfg.Algorithm))
	switch method.(type) {
	case *jwt.SigningMethodHMAC:
		if cfg.Secret == "" {
			return keyset{method: method, missing: errors.New("jwtauth: JWT_SECRET is not set: run `laravel jwt:secret`")}, nil
		}
		secret := []byte(cfg.Secret)
		return keyset{method: method, signKey: secret, verifyKey: secret}, nil
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		return loadAsymmetricKeys(method, cfg.PrivateKey, cfg.PublicKey, jwt.ParseRSAPrivateKeyFromPEM, jwt.ParseRSAPublicKeyFromPEM)
	case *jwt.SigningMethodECDSA:
		return loadAsymmetricKeys(method, cfg.PrivateKey, cfg.PublicKey, jwt.ParseECPrivateKeyFromPEM, jwt.ParseECPublicKeyFromPEM)
	case *jwt.SigningMethodEd25519:
		return loadAsymmetricKeys(method, cfg.PrivateKey, cfg.PublicKey, parseEd25519PrivateKey, jwt.ParseEdPublicKeyFromPEM)
	default:
		return keyset{}, fmt.Errorf("jwtauth: JWT_ALGO %q is unsupported", cfg.Algorithm)
	}
}

func parseEd25519PrivateKey(data []byte) (ed25519.PrivateKey, error) {
	key, err := jwt.ParseEdPrivateKeyFromPEM(data)
	if err != nil {
		return nil, err
	}
	return key.(ed25519.PrivateKey), nil
}

func loadAsymmetricKeys[Private crypto.Signer, Public any](
	method jwt.SigningMethod, privatePEM, publicPEM string,
	parsePrivate func([]byte) (Private, error), parsePublic func([]byte) (Public, error),
) (keyset, error) {
	keys := keyset{method: method}
	if privatePEM != "" {
		key, err := readKey(privatePEM, "JWT_PRIVATE_KEY", parsePrivate)
		if err != nil {
			return keyset{}, err
		}
		keys.signKey, keys.verifyKey = key, key.Public()
		if err := checkCurve(method, keys.verifyKey, "JWT_PRIVATE_KEY"); err != nil {
			return keyset{}, err
		}
	}
	if publicPEM != "" {
		key, err := readKey(publicPEM, "JWT_PUBLIC_KEY", parsePublic)
		if err != nil {
			return keyset{}, err
		}
		if err := checkCurve(method, key, "JWT_PUBLIC_KEY"); err != nil {
			return keyset{}, err
		}
		keys.verifyKey = key
	}
	if keys.verifyKey == nil {
		return keyset{}, errors.New("jwtauth: JWT_PRIVATE_KEY or JWT_PUBLIC_KEY is required for asymmetric algorithms")
	}
	if privatePEM != "" && publicPEM != "" {
		const probe = "jwtauth key pair check"
		signature, err := method.Sign(probe, keys.signKey)
		if err != nil {
			return keyset{}, fmt.Errorf("jwtauth: JWT_PRIVATE_KEY could not sign with %s: %w", method.Alg(), err)
		}
		if err := method.Verify(probe, signature, keys.verifyKey); err != nil {
			return keyset{}, fmt.Errorf("jwtauth: JWT_PUBLIC_KEY does not match JWT_PRIVATE_KEY: %w", err)
		}
	}
	return keys, nil
}

func checkCurve(method jwt.SigningMethod, key any, setting string) error {
	if public, ok := key.(*ecdsa.PublicKey); ok {
		// x509 parses the standard NIST curves, which have distinct bit sizes.
		if public.Params().BitSize != method.(*jwt.SigningMethodECDSA).CurveBits {
			return fmt.Errorf("jwtauth: %s curve %s does not match JWT_ALGO %s", setting, public.Params().Name, method.Alg())
		}
	}
	return nil
}

func readKey[K any](value, setting string, parse func([]byte) (K, error)) (K, error) {
	var zero K
	data := []byte(value)
	if path, ok := strings.CutPrefix(value, "file://"); ok {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return zero, fmt.Errorf("jwtauth: %s: %w", setting, err)
		}
	}
	key, err := parse(data)
	if err != nil {
		return zero, fmt.Errorf("jwtauth: %s: %w", setting, err)
	}
	return key, nil
}
