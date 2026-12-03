package jwtauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestKeysAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		algorithms []Algorithm
		key        crypto.Signer
	}{
		{[]Algorithm{HS256, HS384, HS512}, nil},
		{[]Algorithm{RS256, RS384, RS512, PS256, PS384, PS512}, rsaKey},
		{[]Algorithm{ES256}, generateKeyTestEC(t, elliptic.P256())},
		{[]Algorithm{ES384}, generateKeyTestEC(t, elliptic.P384())},
		{[]Algorithm{ES512}, generateKeyTestEC(t, elliptic.P521())},
		{[]Algorithm{EdDSA}, edKey},
	} {
		for _, alg := range tt.algorithms {
			t.Run(string(alg), func(t *testing.T) {
				if tt.key == nil {
					checkKeyTestRoundTrip(t, Config[configUser]{Algorithm: alg, Secret: strings.Repeat("x", 64)})
					return
				}
				private, public := encodeKeyTestPair(t, tt.key)
				checkKeyTestRoundTrip(t, Config[configUser]{Algorithm: alg, PrivateKey: private, PublicKey: public})
				checkKeyTestRoundTrip(t, Config[configUser]{Algorithm: alg, PrivateKey: private})
				t.Run("verify-only", func(t *testing.T) {
					keys, err := loadKeys(Config[configUser]{Algorithm: alg, PublicKey: public})
					if err != nil {
						t.Fatal(err)
					}
					if keys.signKey != nil {
						t.Fatal("verify-only keyset has a signing key")
					}
					verifyKeyTestToken(t, keys, signKeyTestToken(t, keys.method, tt.key))
				})
				switch key := tt.key.(type) {
				case *rsa.PrivateKey:
					checkKeyTestRoundTrip(t, Config[configUser]{
						Algorithm:  alg,
						PrivateKey: encodeKeyTestPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)),
						PublicKey:  encodeKeyTestPEM("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&key.PublicKey)),
					})
				case *ecdsa.PrivateKey:
					der, err := x509.MarshalECPrivateKey(key)
					if err != nil {
						t.Fatal(err)
					}
					checkKeyTestRoundTrip(t, Config[configUser]{
						Algorithm: alg, PrivateKey: encodeKeyTestPEM("EC PRIVATE KEY", der), PublicKey: public,
					})
				}
			})
		}
	}
}

func TestKeysFromFiles(t *testing.T) {
	private, public := encodeKeyTestPair(t, generateKeyTestEC(t, elliptic.P256()))
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private key.pem"), filepath.Join(dir, "public key.pem")
	for path, data := range map[string]string{privatePath: private, publicPath: public} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	checkKeyTestRoundTrip(t, Config[configUser]{
		Algorithm: ES256, PrivateKey: "file://" + privatePath, PublicKey: "file://" + publicPath,
	})
}

func TestKeysRejectInvalid(t *testing.T) {
	private, public := encodeKeyTestPair(t, generateKeyTestEC(t, elliptic.P256()))
	_, otherPublic := encodeKeyTestPair(t, generateKeyTestEC(t, elliptic.P256()))
	for _, tt := range []struct {
		name string
		cfg  Config[configUser]
		want string
	}{
		{"unknown method", Config[configUser]{Algorithm: "unknown"}, "JWT_ALGO"},
		{"missing key", Config[configUser]{Algorithm: ES256}, "JWT_PRIVATE_KEY or JWT_PUBLIC_KEY"},
		{"wrong private curve", Config[configUser]{Algorithm: ES384, PrivateKey: private}, "JWT_PRIVATE_KEY curve P-256"},
		{"wrong public curve", Config[configUser]{Algorithm: ES384, PublicKey: public}, "JWT_PUBLIC_KEY curve P-256"},
		{"wrong private type", Config[configUser]{Algorithm: RS256, PrivateKey: private}, "JWT_PRIVATE_KEY"},
		{"wrong public type", Config[configUser]{Algorithm: PS256, PublicKey: public}, "JWT_PUBLIC_KEY"},
		{"mismatched pair", Config[configUser]{Algorithm: ES256, PrivateKey: private, PublicKey: otherPublic}, "JWT_PUBLIC_KEY does not match JWT_PRIVATE_KEY"},
		{"unreadable PEM file", Config[configUser]{Algorithm: ES256, PublicKey: "file://" + filepath.Join(t.TempDir(), "missing.pem")}, "JWT_PUBLIC_KEY"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadKeys(tt.cfg)
			if err == nil || !strings.HasPrefix(err.Error(), "jwtauth: ") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("loadKeys() = %v, want jwtauth error mentioning %s", err, tt.want)
			}
		})
	}
}

func TestKeysRejectAlgorithmConfusion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, public := encodeKeyTestPair(t, key)
	keys, err := loadKeys(Config[configUser]{Algorithm: RS256, PublicKey: public})
	if err != nil {
		t.Fatal(err)
	}
	forged := signKeyTestToken(t, jwt.SigningMethodHS256, []byte(public))
	token, err := jwt.Parse(forged, func(*jwt.Token) (any, error) {
		return keys.verifyKey, nil
	}, jwt.WithValidMethods([]string{keys.method.Alg()}))
	if err == nil || !strings.Contains(err.Error(), "signing method HS256 is invalid") || (token != nil && token.Valid) {
		t.Fatalf("forged token was not rejected by the algorithm check: %v", err)
	}
}

func generateKeyTestEC(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encodeKeyTestPair(t *testing.T, key crypto.Signer) (private, public string) {
	t.Helper()
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return encodeKeyTestPEM("PRIVATE KEY", privDER), encodeKeyTestPEM("PUBLIC KEY", pubDER)
}

func encodeKeyTestPEM(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func checkKeyTestRoundTrip(t *testing.T, cfg Config[configUser]) {
	t.Helper()
	keys, err := loadKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if keys.method.Alg() != string(cfg.Algorithm) {
		t.Fatalf("signing method = %s, want %s", keys.method.Alg(), cfg.Algorithm)
	}
	verifyKeyTestToken(t, keys, signKeyTestToken(t, keys.method, keys.signKey))
}

func signKeyTestToken(t *testing.T, method jwt.SigningMethod, key any) string {
	t.Helper()
	encoded, err := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "42"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func verifyKeyTestToken(t *testing.T, keys keyset, encoded string) {
	t.Helper()
	token, err := jwt.Parse(encoded, func(*jwt.Token) (any, error) {
		return keys.verifyKey, nil
	}, jwt.WithValidMethods([]string{keys.method.Alg()}))
	if err != nil || !token.Valid {
		t.Fatalf("jwt.Parse error = %v, want valid token", err)
	}
}
