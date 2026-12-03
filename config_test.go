package jwtauth

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/config"
)

type configUser struct{ ID int64 }

func TestConfigFromEnv(t *testing.T) {
	app := &config.Config{App: config.App{URL: "https://example.test"}}
	defaults := Config[configUser]{
		Algorithm: HS256, TTL: time.Hour, RefreshTTL: 14 * 24 * time.Hour,
		RequiredClaims: []string{"iss", "iat", "exp", "nbf", "sub", "jti"},
		LockSubject:    true, Issuer: app.App.URL, BlacklistEnabled: true,
		Sources: []Source{Header{}, Query{}, Cookie{}}, Users: auth.ModelUsers[configUser]{},
	}
	configured := defaults
	configured.Secret = "secret"
	configured.PublicKey = "file:///public.pem"
	configured.PrivateKey = "file:///private.pem"
	configured.Algorithm = RS384
	configured.TTL = 45 * time.Minute
	configured.RefreshTTL = 80 * time.Minute
	configured.Leeway = 3 * time.Second
	configured.LockSubject = false
	configured.Issuer = "https://issuer.test"
	configured.Audience = "api"
	configured.BlacklistEnabled = false
	configured.BlacklistGracePeriod = 9 * time.Second
	noExpiry := defaults
	noExpiry.TTL = 0

	for _, tt := range []struct {
		name string
		env  map[string]string
		want Config[configUser]
	}{
		{"defaults", nil, defaults},
		{"overrides", map[string]string{
			"JWT_SECRET": "secret", "JWT_PUBLIC_KEY": "file:///public.pem", "JWT_PRIVATE_KEY": "file:///private.pem",
			"JWT_ALGO": "RS384", "JWT_TTL": "45", "JWT_REFRESH_TTL": "80", "JWT_LEEWAY": "3",
			"JWT_LOCK_SUBJECT": "false", "JWT_ISSUER": "https://issuer.test", "JWT_AUDIENCE": "api",
			"JWT_BLACKLIST_ENABLED": "false", "JWT_BLACKLIST_GRACE_PERIOD": "9",
			"JWT_REQUIRED_CLAIMS": "aud", "JWT_PERSISTENT_CLAIMS": "aud", "JWT_SOURCES": "input",
		}, configured},
		{"zero TTL", map[string]string{"JWT_TTL": "0"}, noExpiry},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := config.NewEnv(tt.env)
			got, err := configFromEnv[configUser](env, app)
			if err != nil || env.Err() != nil {
				t.Fatalf("configFromEnv error = %v, env.Err() = %v", err, env.Err())
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("configFromEnv = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestConfigDefaultsAreIndependent(t *testing.T) {
	env, app := config.NewEnv(nil), &config.Config{}
	first, err := configFromEnv[configUser](env, app)
	if err != nil {
		t.Fatal(err)
	}
	first.RequiredClaims[0] = "aud"
	first.Sources[0] = Query{}
	second, err := configFromEnv[configUser](env, app)
	if err != nil {
		t.Fatal(err)
	}
	if second.RequiredClaims[0] != "iss" || second.Sources[0] != (Header{}) {
		t.Fatalf("default claims or sources changed: %v, %v", second.RequiredClaims, second.Sources)
	}
}

func TestConfigEnvRecordsTypedErrors(t *testing.T) {
	env := config.NewEnv(map[string]string{
		"JWT_TTL":                    "9223372036854775807",
		"JWT_LEEWAY":                 "1.5",
		"JWT_LOCK_SUBJECT":           "sometimes",
		"JWT_BLACKLIST_GRACE_PERIOD": "later",
	})
	cfg, err := configFromEnv[configUser](env, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TTL != time.Hour || cfg.Leeway != 0 || !cfg.LockSubject || cfg.BlacklistGracePeriod != 0 {
		t.Fatalf("expected fallback values, got %+v", cfg)
	}
	for _, name := range []string{"JWT_TTL", "JWT_LEEWAY", "JWT_LOCK_SUBJECT", "JWT_BLACKLIST_GRACE_PERIOD"} {
		if err := env.Err(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("env.Err() = %v, want error mentioning %s", err, name)
		}
	}
}

func TestConfigPassphrase(t *testing.T) {
	env := config.NewEnv(map[string]string{"JWT_PASSPHRASE": "passphrase"})
	_, err := configFromEnv[configUser](env, &config.Config{})
	if err == nil || !strings.HasPrefix(err.Error(), "jwtauth: JWT_PASSPHRASE") || !strings.Contains(err.Error(), "Decrypt") {
		t.Fatalf("configFromEnv error = %v, want JWT_PASSPHRASE error with decryption guidance", err)
	}
}

func TestConfigValidate(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*Config[configUser])
		want   string
	}{
		{"defaults with secret", func(c *Config[configUser]) {}, ""},
		{"unknown algorithm", func(c *Config[configUser]) { c.Algorithm = "none" }, "JWT_ALGO"},
		{"missing secret", func(c *Config[configUser]) { c.Secret = "" }, ""},
		{"short secret", func(c *Config[configUser]) { c.Secret = strings.Repeat("x", 31) }, "JWT_SECRET"},
		{"secret bytes", func(c *Config[configUser]) { c.Secret = strings.Repeat("é", 16) }, ""},
		{"missing asymmetric key", func(c *Config[configUser]) { c.Algorithm = ES512 }, "JWT_PRIVATE_KEY"},
		{"public key only", func(c *Config[configUser]) { c.Algorithm, c.PublicKey = RS256, "public key" }, ""},
		{"private key only", func(c *Config[configUser]) { c.Algorithm, c.PrivateKey = PS512, "private key" }, ""},
		{"negative TTL", func(c *Config[configUser]) { c.TTL = -time.Minute }, "JWT_TTL"},
		{"negative leeway", func(c *Config[configUser]) { c.Leeway = -time.Second }, "JWT_LEEWAY"},
		{"negative grace period", func(c *Config[configUser]) { c.BlacklistGracePeriod = -time.Second }, "JWT_BLACKLIST_GRACE_PERIOD"},
		{"zero TTL with exp", func(c *Config[configUser]) { c.TTL = 0 }, "JWT_TTL"},
		{"zero TTL without exp", func(c *Config[configUser]) { c.TTL, c.RequiredClaims = 0, []string{"iss", "jti"} }, ""},
		{"required issuer absent", func(c *Config[configUser]) { c.Issuer = "" }, "JWT_ISSUER"},
		{"blacklist without jti", func(c *Config[configUser]) { c.RequiredClaims = []string{"sub"} }, "jti"},
		{"no blacklist without jti", func(c *Config[configUser]) { c.RequiredClaims, c.BlacklistEnabled = []string{"sub"}, false }, ""},
		{"short refresh TTL", func(c *Config[configUser]) { c.RefreshTTL = c.TTL - time.Minute }, "JWT_REFRESH_TTL"},
		{"equal refresh TTL", func(c *Config[configUser]) { c.RefreshTTL = c.TTL }, ""},
		{"unknown required claim", func(c *Config[configUser]) { c.RequiredClaims = []string{"custom"} }, "RequiredClaims"},
		{"required audience absent", func(c *Config[configUser]) { c.RequiredClaims = []string{"aud"} }, "JWT_AUDIENCE"},
		{"required audience configured", func(c *Config[configUser]) { c.RequiredClaims, c.Audience = []string{"aud", "jti"}, "api" }, ""},
		{"no sources", func(c *Config[configUser]) { c.Sources = nil }, "Sources"},
		{"no users", func(c *Config[configUser]) { c.Users = nil }, "Users"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := configFromEnv[configUser](config.NewEnv(map[string]string{
				"JWT_SECRET": strings.Repeat("x", 32),
			}), &config.Config{App: config.App{URL: "https://example.test"}})
			if err != nil {
				t.Fatal(err)
			}
			tt.change(&cfg)
			err = cfg.validate()
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.HasPrefix(err.Error(), "jwtauth: ") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("validate() = %v, want jwtauth error mentioning %s", err, tt.want)
			}
		})
	}
}

func TestConfigValidateJoinsErrors(t *testing.T) {
	cfg := Config[configUser]{Algorithm: HS256, Secret: "short", Leeway: -time.Second}
	err := cfg.validate()
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("validate() = %v, want joined errors", err)
	}
	want := []string{"JWT_SECRET", "JWT_LEEWAY", "Sources", "Users"}
	if len(joined.Unwrap()) != len(want) {
		t.Fatalf("validate() = %v, want %d errors", err, len(want))
	}
	for i, problem := range joined.Unwrap() {
		if !strings.HasPrefix(problem.Error(), "jwtauth: ") || !strings.Contains(problem.Error(), want[i]) {
			t.Errorf("problem = %v, want jwtauth error mentioning %s", problem, want[i])
		}
	}
}

func TestConfigValidateRejectsSubsecondTTL(t *testing.T) {
	cfg := Config[configUser]{Algorithm: HS256, TTL: 500 * time.Millisecond}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "JWT_TTL must be zero or at least a second") {
		t.Errorf("validate() = %v, want a subsecond JWT_TTL error", err)
	}
}
