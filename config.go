package jwtauth

import (
	"errors"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/config"
)

// Algorithm names a signing algorithm, as it appears in a token's alg header.
type Algorithm string

// The supported signing algorithms.
const (
	HS256 Algorithm = "HS256"
	HS384 Algorithm = "HS384"
	HS512 Algorithm = "HS512"
	RS256 Algorithm = "RS256"
	RS384 Algorithm = "RS384"
	RS512 Algorithm = "RS512"
	ES256 Algorithm = "ES256"
	ES384 Algorithm = "ES384"
	ES512 Algorithm = "ES512"
	PS256 Algorithm = "PS256"
	PS384 Algorithm = "PS384"
	PS512 Algorithm = "PS512"
	EdDSA Algorithm = "EdDSA"
)

// Config is the package's settings. Register reads them from the environment,
// then applies the functions passed to [New].
type Config[T any] struct {
	// Secret signs HS* tokens. JWT_SECRET sets it. Generate one with
	// `laravel jwt:secret`.
	Secret string
	// PublicKey and PrivateKey hold PEM keys for the RS*, ES*, PS*, and EdDSA
	// algorithms, either the PEM text or a path prefixed with file://.
	// JWT_PUBLIC_KEY and JWT_PRIVATE_KEY set them.
	PublicKey  string
	PrivateKey string
	// Algorithm signs and verifies tokens. JWT_ALGO sets it; HS256 unless set.
	Algorithm Algorithm
	// TTL is how long a token is valid. JWT_TTL sets it in minutes; 60
	// unless set. Zero issues tokens without exp, which requires removing
	// "exp" from RequiredClaims.
	TTL time.Duration
	// RefreshTTL is how long after its first issue a token may be refreshed,
	// even once expired. JWT_REFRESH_TTL sets it in minutes; 20160 (two weeks)
	// unless set.
	RefreshTTL time.Duration
	// Leeway is the clock skew allowed when checking exp, nbf, and iat.
	// JWT_LEEWAY sets it in seconds; 0 unless set.
	Leeway time.Duration
	// RequiredClaims must be present in every token. Defaults to iss, iat,
	// exp, nbf, sub, and jti.
	RequiredClaims []string
	// PersistentClaims are copied from the old token to the new one on
	// refresh.
	PersistentClaims []string
	// LockSubject adds a prv claim that ties tokens to user type T.
	// JWT_LOCK_SUBJECT sets it; on unless set.
	LockSubject bool
	// Issuer is the iss claim, checked on every token. JWT_ISSUER sets it;
	// APP_URL unless set.
	Issuer string
	// Audience, when set, is the aud claim, checked on every token.
	// JWT_AUDIENCE sets it.
	Audience string
	// BlacklistEnabled makes Invalidate and Refresh reject the old token.
	// JWT_BLACKLIST_ENABLED sets it; on unless set.
	BlacklistEnabled bool
	// BlacklistGracePeriod keeps a blacklisted token working for a while, so
	// parallel requests that hold it finish after one of them refreshes.
	// JWT_BLACKLIST_GRACE_PERIOD sets it in seconds; 0 unless set.
	BlacklistGracePeriod time.Duration
	// Sources are where the guard looks for a token, in order. Defaults to
	// the Authorization header, the token query parameter, and the token
	// cookie.
	Sources []Source
	// Users finds the user a token's sub names. Defaults to
	// auth.ModelUsers[T]. If your application registers its own provider in
	// laravel.Options.Users, set the same one here.
	Users auth.Users[T]
}

// configFromEnv reads the settings from the environment, with defaults for
// any that aren't set.
func configFromEnv[T any](env *config.Env, app *config.Config) (Config[T], error) {
	return Config[T]{}, errors.New("jwtauth: configFromEnv is not implemented")
}

// validate returns an error naming every invalid setting.
func (c Config[T]) validate() error {
	return errors.New("jwtauth: validate is not implemented")
}
