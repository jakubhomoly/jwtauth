# jwtauth

[![Go Reference](https://pkg.go.dev/badge/github.com/jakubhomoly/jwtauth.svg)](https://pkg.go.dev/github.com/jakubhomoly/jwtauth)
[![CI](https://github.com/jakubhomoly/jwtauth/actions/workflows/ci.yml/badge.svg)](https://github.com/jakubhomoly/jwtauth/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/jakubhomoly/jwtauth)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**JWT authentication for [Laravel Go](https://laravel.com/go/docs).**

`jwtauth` is a port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth). It issues, verifies, refreshes, and revokes tokens, and plugs into Laravel Go's request guards, so `r.User`, `auth.User`, and `auth.Can` work as usual.

> **Status:** 0.x, built against `go.laravel.com` v0.1.1 (beta). Pin exact versions.

## Features

- **Drop-in guard:** `jwtauth.Authenticate[models.User]()` on any route group.
- **Refresh with a window:** expired tokens can be refreshed until two weeks after the first login.
- **Revocation:** logout and refresh blacklist the old token in the app cache, with an optional grace period.
- **All common algorithms:** `HS*`, `RS*`, `PS*`, `ES*`, `EdDSA`. Verify-only services need just a public key.
- **Fails fast:** bad config stops the app at startup, not on the first request.
- **Testable:** tokens follow the test clock (`client.Travel`).

## Installation

Requires Go 1.27+.

```sh
go get github.com/jakubhomoly/jwtauth
```

Install it in `bootstrap/app.go`, then generate a secret:

```go
Packages: []laravel.Package{jwtauth.New[models.User]()},
```

```sh
laravel jwt:secret
```

## Quick start

```go
// routes/api.go
func API(route *routing.Router, cfg *config.Config) {
	route.Post("/login", tokens.Store)
	route.Post("/refresh", tokens.Update) // accepts expired tokens inside the refresh window

	route.Middleware(jwtauth.Authenticate[models.User]()).Group(func(route *routing.Router) {
		route.Get("/me", users.Me)
		route.Post("/logout", tokens.Destroy)
	})
}
```

```go
// handlers/tokens/tokens.go
func Store(r *web.Request) *web.Response {
	form, err := r.Validate[Login]()
	if err != nil {
		return web.Fail(err)
	}
	token, err := jwtauth.Attempt[models.User](r, form.Email, form.Password)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(token) // {"access_token": "...", "token_type": "bearer", "expires_in": 3600}
}

func Update(r *web.Request) *web.Response {
	token, err := jwtauth.RefreshToken[models.User](r)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(token)
}

func Destroy(r *web.Request) *web.Response {
	if err := jwtauth.Logout[models.User](r); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
```

Handlers behind `Authenticate` read the user with `r.User[models.User]()`. The user type needs an `ID` field: it becomes the token's `sub`.

## Middleware

| Middleware | Does | tymon |
|---|---|---|
| `Authenticate[T]()` | Requires a valid token. | `jwt.auth` |
| `Optional[T]()` | Authenticates if a valid token is present, otherwise continues as a guest. | `jwt.check` |
| `Refresh[T]{}` | Swaps the token for a new one before the handler, returned in the `Authorization` header. | `jwt.refresh` |
| `AuthenticateAndRenew[T]{}` | Authenticates, then returns a new token in the `Authorization` header. | `jwt.renew` |

Outside requests, use the package directly: `p := jwtauth.From[models.User](ctx)`, then `p.Issue`, `p.Parse`, `p.Refresh`, `p.Invalidate`.

## Configuration

| Variable | Default | |
|---|---|---|
| `JWT_SECRET` | | Secret for `HS*`, 32+ bytes. |
| `JWT_ALGO` | `HS256` | `HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`. |
| `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY` | | PEM text or `file://<path>`. |
| `JWT_TTL` | `60` | Token lifetime, minutes. `0` = never expires. |
| `JWT_REFRESH_TTL` | `20160` | Refresh window from the first login, minutes. |
| `JWT_LEEWAY` | `0` | Clock skew, seconds. |
| `JWT_ISSUER` | `APP_URL` | `iss` claim. |
| `JWT_AUDIENCE` | | `aud` claim, checked when set. |
| `JWT_LOCK_SUBJECT` | `true` | Ties tokens to the user type. |
| `JWT_BLACKLIST_ENABLED` | `true` | Revoke tokens on logout and refresh. |
| `JWT_BLACKLIST_GRACE_PERIOD` | `0` | Seconds an old token keeps working after a refresh. |

Everything else is set in code:

```go
jwtauth.New(func(cfg *jwtauth.Config[models.User]) {
	cfg.PersistentClaims = []string{"tenant"}                          // kept on refresh
	cfg.Sources = []jwtauth.Source{jwtauth.Header{}, jwtauth.Cookie{}} // where to find the token
	cfg.Users = models.Users{}                                         // your custom auth.Users, if you have one
})
```

## Good to know

- **Use a shared cache.** The blacklist lives in the app cache. With `CACHE_STORE=memory`, a token revoked on one server still works on another. Use `database` or `redis`.
- **Custom user provider.** Laravel Go doesn't expose `laravel.Options.Users` to packages. If you register one, set the same one in `cfg.Users`.
- **Custom claims.** Use `jwtauth.WithClaims(map[string]any{...})` per token, or implement `JWTCustomClaims(ctx)` on your user type. Read them back with `jwtauth.ClaimsOf(r)`.
- **No encrypted keys.** `JWT_PASSPHRASE` is refused. Decrypt with `openssl pkcs8 -topk8 -nocrypt`.
- **Errors** are exported (`ErrTokenExpired`, `ErrTokenBlacklisted`, …) and render as 401.
- **Testing.** Use `client.WithToken(token)`. `client.ActingAs` skips request guards, so it never reaches jwtauth.
- **Do you need JWT?** For a simple first-party API, Laravel Go's hashed API tokens are simpler to revoke. JWT fits when other services verify tokens without a database.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
