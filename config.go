package jwtauth

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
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
	if _, ok := env.Lookup("JWT_PASSPHRASE"); ok {
		return Config[T]{}, errors.New("jwtauth: JWT_PASSPHRASE is set, but encrypted private keys are unsupported. Decrypt the private key first (for example, with openssl pkcs8 -topk8 -nocrypt)")
	}

	return Config[T]{
		Secret:               env.String("JWT_SECRET", ""),
		PublicKey:            env.String("JWT_PUBLIC_KEY", ""),
		PrivateKey:           env.String("JWT_PRIVATE_KEY", ""),
		Algorithm:            Algorithm(env.String("JWT_ALGO", string(HS256))),
		TTL:                  envDuration(env, "JWT_TTL", 60, time.Minute),
		RefreshTTL:           envDuration(env, "JWT_REFRESH_TTL", 20160, time.Minute),
		Leeway:               envDuration(env, "JWT_LEEWAY", 0, time.Second),
		RequiredClaims:       []string{"iss", "iat", "exp", "nbf", "sub", "jti"},
		LockSubject:          env.Bool("JWT_LOCK_SUBJECT", true),
		Issuer:               env.String("JWT_ISSUER", app.App.URL),
		Audience:             env.String("JWT_AUDIENCE", ""),
		BlacklistEnabled:     env.Bool("JWT_BLACKLIST_ENABLED", true),
		BlacklistGracePeriod: envDuration(env, "JWT_BLACKLIST_GRACE_PERIOD", 0, time.Second),
		Sources:              []Source{Header{}, Query{}, Cookie{}},
		Users:                auth.ModelUsers[T]{},
	}, nil
}

func envDuration(env *config.Env, name string, fallback int64, unit time.Duration) time.Duration {
	return env.Value(name, time.Duration(fallback)*unit, func(value string) (time.Duration, error) {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < math.MinInt64/int64(unit) || n > math.MaxInt64/int64(unit) {
			return 0, errors.New("isn't a whole number within the supported duration range")
		}
		return time.Duration(n) * unit, nil
	})
}

// validate returns an error naming every invalid setting.
func (c Config[T]) validate() error {
	var problems []error
	switch c.Algorithm {
	case HS256, HS384, HS512:
		// A missing secret is reported when a token is issued or parsed
		// instead, because the app must start for `laravel jwt:secret` to
		// generate one.
		if c.Secret != "" && len(c.Secret) < 32 {
			problems = append(problems, errors.New("jwtauth: JWT_SECRET must be at least 32 bytes for HMAC algorithms"))
		}
	case RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA:
		if c.PrivateKey == "" && c.PublicKey == "" {
			problems = append(problems, errors.New("jwtauth: JWT_PRIVATE_KEY or JWT_PUBLIC_KEY is required for asymmetric algorithms"))
		}
	default:
		problems = append(problems, fmt.Errorf("jwtauth: JWT_ALGO %q is unsupported", c.Algorithm))
	}
	if c.TTL > 0 && c.TTL < time.Second {
		problems = append(problems, errors.New("jwtauth: JWT_TTL must be zero or at least a second"))
	}
	if c.TTL < 0 {
		problems = append(problems, errors.New("jwtauth: JWT_TTL must be nonnegative"))
	}
	if c.TTL > 0 && c.RefreshTTL < c.TTL {
		problems = append(problems, errors.New("jwtauth: JWT_REFRESH_TTL must be at least JWT_TTL"))
	}
	if c.Leeway < 0 {
		problems = append(problems, errors.New("jwtauth: JWT_LEEWAY must be nonnegative"))
	}
	if c.BlacklistGracePeriod < 0 {
		problems = append(problems, errors.New("jwtauth: JWT_BLACKLIST_GRACE_PERIOD must be nonnegative"))
	}
	for _, claim := range c.RequiredClaims {
		switch claim {
		case "sub", "nbf", "iat", "jti":
		case "iss":
			if c.Issuer == "" {
				problems = append(problems, errors.New("jwtauth: JWT_ISSUER or APP_URL is required with iss in RequiredClaims"))
			}
		case "exp":
			if c.TTL == 0 {
				problems = append(problems, errors.New("jwtauth: JWT_TTL cannot be zero with exp in RequiredClaims"))
			}
		case "aud":
			if c.Audience == "" {
				problems = append(problems, errors.New("jwtauth: JWT_AUDIENCE is required with aud in RequiredClaims"))
			}
		default:
			problems = append(problems, fmt.Errorf("jwtauth: RequiredClaims includes unsupported claim %q", claim))
		}
	}
	if c.BlacklistEnabled && !slices.Contains(c.RequiredClaims, "jti") {
		problems = append(problems, errors.New("jwtauth: RequiredClaims must include jti while JWT_BLACKLIST_ENABLED is on, because the blacklist tracks tokens by jti"))
	}
	if len(c.Sources) == 0 {
		problems = append(problems, errors.New("jwtauth: Sources must include at least one token source"))
	}
	if c.Users == nil {
		problems = append(problems, errors.New("jwtauth: Users must be set"))
	}
	return errors.Join(problems...)
}
