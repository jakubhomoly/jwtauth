# jwtauth

JWT authentication for [Laravel Go](https://laravel.com/go/docs), a port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth). It signs, verifies, refreshes, and invalidates tokens, and plugs into Laravel Go's request-guard mechanism (`auth.Via`), so `r.User`, `auth.User`, and `auth.Can` work in your handlers.

**Status:** 0.x. Laravel Go is itself a 0.x beta, so the API of both can change between releases. Pin exact versions in `go.mod`. This module is built against `go.laravel.com` v0.1.1 and requires Go 1.27.

## Install

```sh
go get github.com/jakubhomoly/jwtauth
```

Add the package for your user type to `Packages` in `bootstrap/app.go`:

```go
laravel.Options{
	Packages: []laravel.Package{jwtauth.New[models.User]()},
}
```

Generate a signing secret. This writes `JWT_SECRET` to `.env`:

```sh
laravel jwt:secret
```

| Flag | Effect |
|---|---|
| `--show` | Print a secret and change nothing. |
| `--force` | Replace an existing `JWT_SECRET` without asking. This invalidates every issued token. |

Without `--force`, the command asks before replacing a secret that's set. In non-interactive mode it refuses instead.

## Quick start

```go
// routes/api.go
func API(route *routing.Router, cfg *config.Config) {
	route.Post("/login", tokens.Store)
	// Outside Authenticate, which rejects expired tokens: refresh accepts an
	// expired token inside the refresh window.
	route.Post("/refresh", tokens.Update)

	route.Middleware(jwtauth.Authenticate[models.User]()).Group(func(route *routing.Router) {
		route.Get("/me", users.Me)
		route.Post("/logout", tokens.Destroy)
	})
}
```

```go
// handlers/tokens/tokens.go
type Login struct {
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

func Store(r *web.Request) *web.Response {
	form, err := r.Validate[Login]()
	if err != nil {
		return web.Fail(err)
	}

	token, err := jwtauth.Attempt[models.User](r, form.Email, form.Password)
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

func Update(r *web.Request) *web.Response {
	token, err := jwtauth.RefreshToken[models.User](r)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(token)
}
```

```go
// handlers/users/users.go
func Me(r *web.Request) *web.Response {
	return web.JSON(r.User[models.User]())
}
```

`web.JSON(token)` renders `{"access_token": "...", "token_type": "bearer", "expires_in": 3600}`. `expires_in` is in seconds, and `0` when `JWT_TTL` is `0`. Clients send the token as `Authorization: Bearer <token>`.

The user type needs an `ID` field. The token's `sub` claim is that ID, and the guard finds the user by it.

## Configuration

Settings come from the environment. All are optional except the key material for your algorithm.

| Variable | Default | Unit | Meaning |
|---|---|---|---|
| `JWT_SECRET` | none | | Signing secret for `HS*`. At least 32 bytes. |
| `JWT_ALGO` | `HS256` | | One of `HS256` `HS384` `HS512` `RS256` `RS384` `RS512` `ES256` `ES384` `ES512` `PS256` `PS384` `PS512` `EdDSA`. |
| `JWT_PRIVATE_KEY` | none | | PEM text or `file://<path>`. Signs and verifies. |
| `JWT_PUBLIC_KEY` | none | | PEM text or `file://<path>`. Verifies only. |
| `JWT_TTL` | `60` | minutes | Token lifetime. `0` issues tokens without `exp`, which also needs `exp` removed from `RequiredClaims`. |
| `JWT_REFRESH_TTL` | `20160` (two weeks) | minutes | How long after its first login a token can be refreshed. Must be at least `JWT_TTL`. |
| `JWT_LEEWAY` | `0` | seconds | Clock skew allowed on `exp`, `nbf`, and `iat`. |
| `JWT_LOCK_SUBJECT` | `true` | | Add a `prv` claim that ties tokens to the user type. |
| `JWT_ISSUER` | `APP_URL` | | The `iss` claim, checked on every token. |
| `JWT_AUDIENCE` | none | | The `aud` claim. Checked when set. |
| `JWT_BLACKLIST_ENABLED` | `true` | | Reject invalidated and refreshed tokens. |
| `JWT_BLACKLIST_GRACE_PERIOD` | `0` | seconds | How long a refreshed token keeps working. |

`JWT_PASSPHRASE` isn't supported. If it's set, the application refuses to start. See [Asymmetric keys](#asymmetric-keys).

The application also refuses to start on an unknown algorithm, a `JWT_SECRET` shorter than 32 bytes with an `HS*` algorithm, missing keys with an asymmetric one, a negative `JWT_TTL`, `JWT_LEEWAY`, or `JWT_BLACKLIST_GRACE_PERIOD`, a `JWT_REFRESH_TTL` below `JWT_TTL`, `iss` required with no issuer, `jti` not required while the blacklist is on, or `CACHE_STORE=discard` while the blacklist is on.

A *missing* `JWT_SECRET` doesn't stop the app from starting, so `laravel jwt:secret` can run on a fresh install. Until it's set, issuing or parsing a token fails with a server error that says to run `laravel jwt:secret`.

### Code-only settings

Pass a function to `New` to change settings that have no environment variable, or to override one that does. It runs after the environment is read and before validation.

```go
jwtauth.New[models.User](func(cfg *jwtauth.Config[models.User]) {
	cfg.RequiredClaims = []string{"iss", "iat", "exp", "nbf", "sub", "jti"}
	cfg.PersistentClaims = []string{"tenant"}
	cfg.Sources = []jwtauth.Source{jwtauth.Header{}, jwtauth.Cookie{Name: "session_token"}}
	cfg.Users = myUsers
})
```

| Field | Default | Meaning |
|---|---|---|
| `RequiredClaims` | `iss iat exp nbf sub jti` | Claims every token must have. Allowed names: `iss` `sub` `nbf` `iat` `jti`, `exp` (needs a nonzero `JWT_TTL`), and `aud` (needs `JWT_AUDIENCE`). |
| `PersistentClaims` | none | Custom claims copied from the old token to the new one on refresh. |
| `Sources` | header, `token` query parameter, `token` cookie | Where to look for the token. See [Token sources](#token-sources). |
| `Users` | `auth.ModelUsers[T]{}` | How the guard finds the user a token's `sub` names. |

**If your application registers a custom provider in `laravel.Options.Users`, set the same one in `cfg.Users`.** Laravel Go doesn't expose the application's provider to packages, so the guard uses `auth.ModelUsers[T]{}` unless you say otherwise. `Attempt` isn't affected: it goes through `auth.Validate`, which uses the application's provider.

## Middleware

| Middleware | What it does | tymon equivalent |
|---|---|---|
| `jwtauth.Authenticate[T]()` | Requires a valid token. Missing or invalid returns 401. | `auth:api`, `jwt.auth` |
| `jwtauth.Optional[T]()` | Authenticates when a valid token is present. Otherwise the request continues as a guest. | `jwt.check` |
| `jwtauth.Refresh[T]{}` | Refreshes the request's token before the handler, logs in its user, and sets `Authorization: Bearer <new token>` on the response. Accepts an expired token inside the refresh window. | `jwt.refresh` |
| `jwtauth.AuthenticateAndRenew[T]{}` | Authenticates, runs the handler, then refreshes the token and sets the response header. Past the refresh window, the handler's response goes out without a new token. | `jwt.renew` |

`Authenticate` and `Optional` are functions that return middleware. `Refresh` and `AuthenticateAndRenew` are struct types you use as values:

```go
route.Middleware(jwtauth.AuthenticateAndRenew[models.User]{}).Get("/me", users.Me)
```

Helpers for handlers:

| Function | Does |
|---|---|
| `jwtauth.Attempt[T](r, login, password, opts...)` | Checks credentials with `auth.Validate[T]`, then issues a token. |
| `jwtauth.Logout[T](r)` | Blacklists the request's token. |
| `jwtauth.RefreshToken[T](r)` | Blacklists the request's token and issues a new one. |
| `jwtauth.ClaimsOf(r)` | Returns the request's parsed `*Claims` and whether there are any. |
| `jwtauth.TokenOf(r)` | Returns the raw token the guard used. |

For jobs, commands, and tests, use the package directly. `jwtauth.From[T](ctx)` returns it:

```go
p := jwtauth.From[models.User](ctx)
token, err := p.Issue(ctx, user)
claims, err := p.Parse(ctx, token.AccessToken)
fresh, err := p.Refresh(ctx, token.AccessToken)
err = p.Invalidate(ctx, fresh.AccessToken, true)
```

`From` panics if the application didn't list `jwtauth.New[T]()` in `Packages`.

## Token sources

The guard tries each source in order and uses the first non-empty token. The default order is the `Authorization: Bearer` header, the `token` query parameter, then the `token` cookie.

| Source | Reads | Zero value reads |
|---|---|---|
| `Header{Name, Prefix}` | A header. The prefix is matched case-insensitively and must be followed by whitespace. With a `Name` and no `Prefix`, the whole header value is the token. | `Authorization: Bearer` |
| `Query{Key}` | A query-string parameter. | `?token=` |
| `Cookie{Name}` | A cookie. | `token` |
| `Input{Key}` | A top-level string field of the JSON or form body. | `token` |
| `RouteParam{Name}` | A route parameter. | `{token}` |

`Input` and `RouteParam` aren't in the default order. Opt in by setting `Sources`:

```go
cfg.Sources = []jwtauth.Source{
	jwtauth.Header{},
	jwtauth.Header{Name: "X-Api-Token"},
	jwtauth.RouteParam{Name: "token"},
}
```

To add your own, implement `Source` and return `""` when the request has none:

```go
type Source interface {
	Token(r *web.Request) string
}
```

Laravel Go decrypts cookies on `web` routes and not on `api` routes, so on `api` routes the cookie must hold the plain token. There's no `decrypt_cookies` setting.

A token in a query string ends up in access logs and browser history. Drop `Query{}` from `Sources` if you don't need it.

## Custom claims

Add claims to one token with `WithClaims`:

```go
token, err := p.Issue(ctx, user, jwtauth.WithClaims(map[string]any{"tenant": "acme"}))
token, err = jwtauth.Attempt[models.User](r, email, password, jwtauth.WithClaims(map[string]any{"device": "ios"}))
```

`WithTTL(d)` overrides `JWT_TTL` for one token.

Add claims to every token for a user type by implementing `CustomClaimer` on `*T`:

```go
func (u *User) JWTCustomClaims(ctx context.Context) map[string]any {
	return map[string]any{"role": u.Role}
}
```

By default `sub` is the user's `ID`. To use something else, implement `Identifier`. The guard looks the user up by that value, so your `Users` provider must accept it.

```go
func (u *User) JWTIdentifier() string { return u.UUID }
```

Merge order: registered claims, then `CustomClaimer`, then `WithClaims`, so a `WithClaims` key wins over a `CustomClaimer` key of the same name. A custom claim named `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, or `prv` makes `Issue` fail.

Read claims in a handler with `ClaimsOf`:

```go
func Role(r *web.Request) *web.Response {
	claims, ok := jwtauth.ClaimsOf(r)
	if !ok {
		return web.Fail(jwtauth.ErrTokenAbsent)
	}
	role, _ := claims.Get("role")

	return web.JSON(map[string]any{"role": role, "jti": claims.ID})
}
```

`Claims` embeds `jwt.RegisteredClaims` and adds `Prv` and `Custom`. `Get(name)` returns `sub`, `iss`, `jti`, and `prv` as `string`; `exp`, `nbf`, and `iat` as `time.Time`; `aud` as `[]string`; and anything else from `Custom` as its JSON-decoded value (numbers are `float64`). It reports `false` when the token lacks the claim.

## Refresh and the blacklist

**Refresh window.** A token can be refreshed until `JWT_REFRESH_TTL` after its first login, even after it has expired. The new token keeps the original `iat`, so the window is anchored to the first login and a chain of refreshes can't extend it. It gets a fresh `jti`, `nbf`, and `exp`, and keeps `sub`, `prv`, and the `PersistentClaims`. Other custom claims aren't carried over. Past the window, refresh fails with `ErrRefreshExpired`, even for a token that hasn't expired.

**Blacklist.** Refreshing blacklists the old token, and so does `Invalidate`. Entries are stored in the application cache under `jwtauth:blacklist:<jti>` and expire once the token can no longer be parsed or refreshed.

**Grace period.** `JWT_BLACKLIST_GRACE_PERIOD` keeps a refreshed token working for that many seconds, so parallel requests that hold the old token can finish after one of them refreshes. If several requests refresh the same token at once, the first entry wins and the grace period runs from it. A second refresh of the same token fails with `ErrTokenBlacklisted` once the grace period ends.

**Invalidate forever.** `Invalidate(ctx, raw, false)` blacklists after the grace period, like a refresh. `Invalidate(ctx, raw, true)` blacklists at once, ignoring the grace period. Invalidating an already blacklisted token succeeds. Laravel Go requires a lifetime on every cached value, so an entry lasts until the token could no longer be used (its `exp` or the end of its refresh window, whichever is later); for a token without `exp` (`JWT_TTL=0`), the entry lasts 10 years. With `JWT_BLACKLIST_ENABLED=false`, `Invalidate` does nothing and refreshing doesn't block the old token.

> **Cache store.** The blacklist lives in the cache. With `CACHE_STORE=memory`, each process has its own cache, so a token logged out on one server is still valid on the others, and every entry is lost on restart. Use the `database` or `redis` store whenever the application runs more than one process.

## Asymmetric keys

For `RS*`, `PS*`, `ES*`, and `EdDSA`, set `JWT_ALGO` and the key variables. Each value is PEM text or `file://` followed by a path:

```sh
JWT_ALGO=RS256
JWT_PRIVATE_KEY=file:///etc/app/jwt-private.pem
JWT_PUBLIC_KEY=file:///etc/app/jwt-public.pem
```

- A private key alone is enough. The public key is derived from it.
- With both set, startup signs and verifies a probe and refuses to start if the keys don't match.
- For `ES*`, the key's curve must match the algorithm: P-256 for `ES256`, P-384 for `ES384`, P-521 for `ES512`.
- Verification accepts only the configured algorithm, so a token can't pick a different one.

**Verify-only services.** A service that checks tokens but never issues them needs only `JWT_PUBLIC_KEY`. `Parse` and the guard work. `Issue`, `Refresh`, and `Attempt` return an error saying no private key is configured. The service must use the same `JWT_ISSUER` (and `JWT_AUDIENCE`, if set) as the issuer. It sees blacklist entries only if it shares the issuer's cache store.

**No encrypted keys.** Go's standard library no longer decrypts PEM, so passphrase-protected keys aren't supported, and setting `JWT_PASSPHRASE` stops the application at startup. Decrypt the key first:

```sh
openssl pkcs8 -topk8 -nocrypt -in encrypted.pem -out jwt-private.pem
```

## Errors

Each exported error renders as `401 Unauthorized`. Compare with `errors.Is`.

| Error | Meaning |
|---|---|
| `ErrTokenAbsent` | No token in any source. |
| `ErrTokenInvalid` | Bad signature, wrong algorithm, wrong issuer or audience, a missing required claim, `nbf` in the future, or a malformed token. The cause is wrapped. |
| `ErrTokenExpired` | The token's `exp` has passed. |
| `ErrTokenBlacklisted` | The token was logged out or refreshed. |
| `ErrRefreshExpired` | The token is past its refresh window. |
| `ErrSubjectMismatch` | The `prv` claim doesn't match this user type. |
| `ErrUserNotFound` | The token's `sub` names no user. |

## Testing your app

Use `client.WithToken(token)`. It sends the token as a Bearer header, so the request passes through jwtauth. `client.ActingAs` skips request guards and doesn't exercise jwtauth.

```go
func TestMe(t *testing.T) {
	client := laraveltest.New(t, options) // options lists jwtauth.New[models.User]()
	ctx := client.Context()

	user := &models.User{Email: "ada@example.com"}
	if err := model.Create(ctx, user); err != nil {
		t.Fatal(err)
	}
	token, err := jwtauth.From[models.User](ctx).Issue(ctx, user)
	if err != nil {
		t.Fatal(err)
	}

	client.WithToken(token.AccessToken).Get("/api/me").AssertOK()
	client.Get("/api/me").AssertUnauthorized()
}
```

To test expiry, move the application's clock with `client.Travel`. Every token time check follows it:

```go
client.Travel(2 * time.Hour).WithToken(token.AccessToken).Get("/api/me").AssertUnauthorized()
```

## Differences from tymon/jwt-auth

| tymon/jwt-auth | jwtauth |
|---|---|
| Facades (`JWTAuth::...`, `auth('api')->...`) | None. Use `Attempt`, `Logout`, `RefreshToken`, `ClaimsOf`, `TokenOf`, or `From[T](ctx)`. |
| `JWTSubject` required on the user | Not required. The user's `ID` is the `sub`. `Identifier` and `CustomClaimer` are optional. |
| `iss` is the request URL | `iss` is fixed: `JWT_ISSUER`, else `APP_URL`. |
| `JWT_PASSPHRASE` for encrypted keys | Not supported. Startup fails if set. |
| Multiple guards and user models | One user type per app in v0. |
| `decrypt_cookies` setting | None. Laravel Go decrypts cookies on `web` routes. |
| Lumen and `$_SERVER` header fallbacks | Not ported. |
| `prv` hashes the model class | Same idea, hashing the user type's package path and name. Tokens aren't interchangeable with tymon's. |
| Exceptions | Exported `Err*` values that render as 401. |

## When not to use JWT

Laravel Go's authentication docs recommend hashed opaque API tokens for simple first-party APIs. You revoke one by deleting a row, and there's nothing to keep in sync. JWTs fit when separate services must verify tokens statelessly, ideally signed with `RS256` or `EdDSA` and checked with a public key. A JWT can't be revoked before it expires without the blacklist, which brings back shared state.
