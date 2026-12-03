package jwtauth_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jakubhomoly/jwtauth"
	"github.com/jakubhomoly/jwtauth/internal/testapp"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

const (
	email    = "user@example.test"
	password = "correct password"
)

func credentials(password string) map[string]string {
	return map[string]string{"email": email, "password": password}
}

func logIn(t *testing.T, client *laraveltest.Client) jwtauth.Token {
	t.Helper()

	token := client.PostJSON("/login", credentials(password)).AssertOK().JSON[jwtauth.Token]()
	if token.AccessToken == "" {
		t.Fatal("login returned an empty access token")
	}

	return token
}

func TestJWTLoginAndAuthenticate(t *testing.T) {
	client := testapp.New(t, nil)
	user := testapp.CreateUser(t, client, email, password)
	token := logIn(t, client)

	if token.TokenType != "bearer" || token.ExpiresIn != 3600 {
		t.Errorf("token_type = %q, expires_in = %d, want bearer and 3600", token.TokenType, token.ExpiresIn)
	}
	client.WithToken(token.AccessToken).Get("/me").AssertOK().
		AssertJSONPath("id", user.ID).
		AssertJSONPath("email", user.Email).
		AssertJSONMissingPath("password")
	client.PostJSON("/login", credentials("wrong password")).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	client.Get("/me").AssertUnauthorized()
	client.WithToken("garbage").Get("/me").AssertUnauthorized().
		AssertJSONPath("message", "Token is invalid.")

	client.Travel(time.Hour + time.Second)
	client.WithToken(token.AccessToken).Get("/me").AssertUnauthorized().
		AssertJSONPath("message", "Token has expired.")
}

func TestJWTLogout(t *testing.T) {
	client := testapp.New(t, nil)
	testapp.CreateUser(t, client, email, password)
	bearer := client.WithToken(logIn(t, client).AccessToken)

	bearer.PostJSON("/logout", nil).AssertNoContent()
	bearer.Get("/me").AssertUnauthorized().AssertJSONPath("message", "Token has been blacklisted.")
}

func TestJWTRefreshRotatesToken(t *testing.T) {
	for _, grace := range []time.Duration{0, time.Minute} {
		t.Run(grace.String(), func(t *testing.T) {
			client := testapp.New(t, func(cfg *jwtauth.Config[testapp.User]) {
				cfg.BlacklistGracePeriod = grace
			})
			user := testapp.CreateUser(t, client, email, password)
			raw := logIn(t, client).AccessToken
			bearer := client.WithToken(raw)

			fresh := bearer.PostJSON("/refresh", nil).AssertOK().JSON[jwtauth.Token]()
			if fresh.AccessToken == "" || fresh.AccessToken == raw {
				t.Fatal("refresh did not return a different access token")
			}
			client.WithToken(fresh.AccessToken).Get("/me").AssertOK().AssertJSONPath("id", user.ID)
			if grace > 0 {
				bearer.Get("/me").AssertOK()
				client.Travel(grace + time.Second)
			}
			bearer.Get("/me").AssertUnauthorized().AssertJSONPath("message", "Token has been blacklisted.")
		})
	}
}

func TestJWTRefreshWindow(t *testing.T) {
	client := testapp.New(t, func(cfg *jwtauth.Config[testapp.User]) {
		cfg.TTL = time.Minute
		cfg.RefreshTTL = 3 * time.Minute
	})
	testapp.CreateUser(t, client, email, password)
	raw := logIn(t, client).AccessToken

	client.Travel(2 * time.Minute)
	bearer := client.WithToken(raw)
	bearer.Get("/me").AssertUnauthorized().AssertJSONPath("message", "Token has expired.")
	fresh := bearer.PostJSON("/refresh", nil).AssertOK().JSON[jwtauth.Token]()
	client.WithToken(fresh.AccessToken).Get("/me").AssertOK()

	client.Travel(2 * time.Minute)
	client.WithToken(fresh.AccessToken).PostJSON("/refresh", nil).AssertUnauthorized().
		AssertJSONPath("message", "Token can no longer be refreshed.")
}

func TestJWTRejectsDeletedUser(t *testing.T) {
	client := testapp.New(t, nil)
	user := testapp.CreateUser(t, client, email, password)
	bearer := client.WithToken(logIn(t, client).AccessToken)
	if err := model.Delete(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	bearer.Get("/me").AssertUnauthorized().AssertJSONPath("message", "User not found.")
}

func TestJWTQueryAndCookieSources(t *testing.T) {
	client := testapp.New(t, nil)
	user := testapp.CreateUser(t, client, email, password)
	raw := logIn(t, client).AccessToken

	client.Get("/me?token="+url.QueryEscape(raw)).AssertOK().AssertJSONPath("id", user.ID)
	client.WithCookie("token", raw).Get("/me").AssertOK().AssertJSONPath("id", user.ID)
}

func TestJWTOptionalAuthentication(t *testing.T) {
	client := testapp.New(t, nil)
	user := testapp.CreateUser(t, client, email, password)
	raw := logIn(t, client).AccessToken

	client.WithToken(raw).Get("/maybe").AssertOK().AssertJSONPath("id", user.ID)
	client.Get("/maybe").AssertOK().AssertExactJSON(map[string]bool{"guest": true})
	client.WithToken("garbage").Get("/maybe").AssertOK().AssertExactJSON(map[string]bool{"guest": true})
}

func TestJWTRefreshAndRenewMiddleware(t *testing.T) {
	for _, path := range []string{"/refreshing", "/renewing"} {
		t.Run(path[1:], func(t *testing.T) {
			client := testapp.New(t, nil)
			user := testapp.CreateUser(t, client, email, password)
			raw := logIn(t, client).AccessToken

			res := client.WithToken(raw).Get(path).AssertOK().AssertJSONPath("id", user.ID)
			header := res.Header.Get("Authorization")
			fresh, ok := strings.CutPrefix(header, "Bearer ")
			if !ok || fresh == "" || fresh == raw {
				t.Fatal("Authorization did not contain a replacement Bearer token")
			}
			client.WithToken(fresh).Get("/me").AssertOK().AssertJSONPath("id", user.ID)
			client.WithToken(raw).Get("/me").AssertUnauthorized().
				AssertJSONPath("message", "Token has been blacklisted.")
			client.WithToken("garbage").Get(path).AssertUnauthorized().
				AssertJSONPath("message", "Token is invalid.").
				AssertHeaderMissing("Authorization")
		})
	}
}

type hiddenUsers struct {
	auth.ModelUsers[testapp.User]
}

func (hiddenUsers) Find(context.Context, string) (*testapp.User, error) {
	return nil, nil
}

func TestJWTUsesConfiguredUsers(t *testing.T) {
	client := testapp.New(t, func(cfg *jwtauth.Config[testapp.User]) {
		cfg.Users = hiddenUsers{}
	})
	testapp.CreateUser(t, client, email, password)
	raw := logIn(t, client).AccessToken

	client.WithToken(raw).Get("/me").AssertUnauthorized().AssertJSONPath("message", "User not found.")
}

func TestJWTHandlerReadsGuardTokenAndClaims(t *testing.T) {
	var reads atomic.Int32
	client := testapp.New(t, func(cfg *jwtauth.Config[testapp.User]) {
		cfg.Sources = []jwtauth.Source{countedHeader{reads: &reads}}
	})
	user := testapp.CreateUser(t, client, email, password)
	token, err := jwtauth.From[testapp.User](client.Context()).Issue(
		client.Context(), &user, jwtauth.WithClaims(map[string]any{"role": "reader"}),
	)
	if err != nil {
		t.Fatal(err)
	}

	client.WithToken(token.AccessToken).Get("/claims").AssertOK().
		AssertJSONPath("found", true).
		AssertJSONPath("raw", token.AccessToken).
		AssertJSONPath("claims.sub", strconv.FormatInt(user.ID, 10)).
		AssertJSONPath("claims.role", "reader")
	if got := reads.Load(); got != 1 {
		t.Errorf("token source read %d times, want 1", got)
	}
}

type countedHeader struct {
	reads *atomic.Int32
}

func (h countedHeader) Token(r *web.Request) string {
	h.reads.Add(1)

	return (jwtauth.Header{}).Token(r)
}

func TestJWTSecretCommand(t *testing.T) {
	result := testapp.New(t, nil).Command("jwt:secret --show").AssertSuccessful()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(result.Stdout))
	if err != nil || len(raw) != 64 {
		t.Fatalf("jwt:secret output was not a base64-encoded 64-byte secret (decoded %d bytes, error %v)", len(raw), err)
	}
}

func TestJWTStartupRequiresRSAKey(t *testing.T) {
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":  string(config.Testing),
			"JWT_ALGO": "RS256",
		}),
		Packages: []laravel.Package{jwtauth.New[testapp.User]()},
	})
	if err == nil {
		defer app.Close()
		t.Error("startup succeeded without an RSA key")
	} else if !strings.Contains(err.Error(), "JWT_PRIVATE_KEY or JWT_PUBLIC_KEY") {
		t.Errorf("startup error = %v, want an error about missing RSA keys", err)
	}
}

func TestJWTFreshInstallRunsSecretCommand(t *testing.T) {
	client := testapp.New(t, nil, laraveltest.Env(map[string]string{"JWT_SECRET": ""}))

	client.Command("jwt:secret --show").AssertSuccessful()
	testapp.CreateUser(t, client, email, password)
	client.PostJSON("/login", credentials(password)).AssertServerError()
}

func TestJWTStartupRejectsDiscardCacheWithBlacklist(t *testing.T) {
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":     string(config.Testing),
			"CACHE_STORE": "discard",
			"JWT_SECRET":  strings.Repeat("x", 32),
		}),
		Packages: []laravel.Package{jwtauth.New[testapp.User]()},
	})
	if err == nil {
		defer app.Close()
		t.Error("startup succeeded with CACHE_STORE=discard and the blacklist on")
	} else if !strings.Contains(err.Error(), "CACHE_STORE=discard") {
		t.Errorf("startup error = %v, want one about CACHE_STORE=discard", err)
	}
}

func TestJWTRenewPastRefreshWindowKeepsResponse(t *testing.T) {
	client := testapp.New(t, func(cfg *jwtauth.Config[testapp.User]) {
		cfg.RefreshTTL = cfg.TTL
	})
	user := testapp.CreateUser(t, client, email, password)
	raw := logIn(t, client).AccessToken

	// The refreshed token keeps the first iat, so it outlives the refresh
	// window: valid for an hour from now, refreshable for only half that.
	client.Travel(30 * time.Minute)
	fresh := client.WithToken(raw).PostJSON("/refresh", nil).AssertOK().JSON[jwtauth.Token]()
	client.Travel(40 * time.Minute)

	res := client.WithToken(fresh.AccessToken).Get("/renewing").AssertOK().AssertJSONPath("id", user.ID)
	if header := res.Header.Get("Authorization"); header != "" {
		t.Errorf("Authorization = %q, want none once the token can't be refreshed", header)
	}
}

func TestJWTSecondAppKeepsItsOwnKeys(t *testing.T) {
	pkg := jwtauth.New[testapp.User]()
	build := func(secret string) *laravel.App {
		app, err := laravel.New(laravel.Options{
			Env: config.NewEnv(map[string]string{
				"APP_ENV":     string(config.Testing),
				"CACHE_STORE": "memory",
				"JWT_SECRET":  secret,
			}),
			Packages: []laravel.Package{pkg},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { app.Close() })

		return app
	}

	ctx := build(strings.Repeat("a", 32)).Context(context.Background())
	token, err := jwtauth.From[testapp.User](ctx).Issue(ctx, &testapp.User{ID: 1})
	if err != nil {
		t.Fatal(err)
	}
	build(strings.Repeat("b", 32))

	if _, err := jwtauth.From[testapp.User](ctx).Parse(ctx, token.AccessToken); err != nil {
		t.Errorf("the first app rejected its own token after a second app started: %v", err)
	}
}
