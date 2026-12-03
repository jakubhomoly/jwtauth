# jwtauth: JWT authentication for Laravel Go

A port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth) (2.x) to [Laravel Go](https://laravel.com/go/docs) (0.x beta, released 2026-12-02).

- Module: `github.com/jakubhomoly/jwtauth`
- Package: `jwtauth`
- Signing: `github.com/golang-jwt/jwt/v5`
- Framework: `go.laravel.com`

Facts below about Laravel Go come from the 0.x docs (`/go/docs/0.x/*.md`). Anything marked **[verify]** is not documented and must be confirmed against the module source in Phase 0 before you build on it.

---

## 1. Goals and non-goals

**Goals**
- Stateless bearer-token auth for `api`-group routes, through Laravel Go's request-guard mechanism (`auth.Via`).
- Feature parity with tymon's core: issue, parse, validate, refresh (with a refresh window), invalidate (blacklist with grace period), custom and persistent claims, subject locking, configurable token sources, a `jwt:secret` command.
- Idiomatic Laravel Go package: `Register(*laravel.Registrar)`, settings from `app.Env()`, functional `configure` overrides, startup checks, service lookup with `From(ctx)`.
- Tests through `laraveltest`, with time travel instead of sleeps.

**Non-goals (v0.x)**
- Facades, `JWTAuth::parseToken()->...` chains, a `JWTSubject` base interface that users must implement. Go doesn't have facades, and the framework already knows the user's ID.
- Encrypted private keys (`JWT_PASSPHRASE`). Go's stdlib dropped PEM encryption and golang-jwt doesn't parse encrypted PKCS#8. If the variable is set, startup fails with a clear message.
- Multiple user types in one app (tymon's multi-guard). One `jwtauth.New[T]()` per app in v0. Revisit after v0.1.
- Lumen and route-param parsers that are Laravel-PHP specific (`LumenRouteParams`, `$_SERVER` header fallbacks).

---

## 2. How tymon maps onto Laravel Go

| tymon/jwt-auth | Laravel Go | jwtauth |
|---|---|---|
| `JWTGuard` (`auth:api`) | `auth.Via(func(*web.Request) (*T, error))` request guard | `jwtauth.Authenticate[T]()` returns `auth.Via(guard)` |
| `Providers\Auth\Illuminate` (find user by `sub`) | app's `UserProvider` (`Find(ctx, id)`); `model.Find[T](ctx, id)` | Use the app's registered provider if reachable **[verify]**, else `model.Find[T]` |
| `Providers\Storage\Illuminate` (blacklist) | `cache.Add`, `cache.Get`, `cache.Has`, `cache.Forget`, TTL required | `blacklist.go` on the app cache |
| `Providers\JWT\Lcobucci` / `Namshi` | none | `golang-jwt/jwt/v5` |
| `Http\Parser\*` | `r.BearerToken()`, `r.Cookie`, `r.Query`, `r.PathValue` | `Source` chain |
| `Http\Middleware\Authenticate` | `auth.Via` | `Authenticate[T]()` |
| `Http\Middleware\Check` (optional auth) | none built in | `Optional[T]()` **[verify how to attach a user without failing]** |
| `Http\Middleware\RefreshToken` | `Handle(r *web.Request, next web.Next) *web.Response`, `.WithHeader` | `Refresh[T]{}` |
| `Http\Middleware\AuthenticateAndRenew` | same | `AuthenticateAndRenew[T]{}` |
| `JWTSubject::getJWTIdentifier()` | `auth.ID(ctx)` returns the user's ID as text | Default: `auth.ID(auth.WithUser(ctx, u))` **[verify]**. Override: optional `Identifier` interface |
| `JWTSubject::getJWTCustomClaims()` | none | Optional `CustomClaimer` interface on `T` |
| `config/jwt.php` | `app.Env()` + `New(configure ...func(*Config))` | `Config` |
| `JWTGenerateSecretCommand` | `app.Commands(...)` with `Name`/`Description`/`Flags`/`Run` | `jwt:secret` |
| Exceptions (`TokenExpiredException`, ...) | errors with a `StatusCode() int` method render with that status | Typed errors, all `401` |
| `Carbon::now()` / `Utils::now()` | `date.Now(ctx)` (honors `client.Travel` in tests) | All time reads through `date.Now(ctx)` |

---

## 3. Public API

```go
package jwtauth

// Package installs JWT auth for user type T.
type Package[T any] struct { /* cfg, signer, configure funcs */ }

func New[T any](configure ...func(cfg *Config)) *Package[T]
func (p *Package[T]) Register(app *laravel.Registrar) error

// From returns the installed package (the token manager) for T.
func From[T any](ctx context.Context) *Package[T]

// Issuing
type Token struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`   // "bearer"
	ExpiresIn   int    `json:"expires_in"`   // seconds; 0 when TTL is off
}
func (p *Package[T]) Issue(ctx context.Context, user *T, opts ...IssueOption) (Token, error)
func WithClaims(claims map[string]any) IssueOption
func WithTTL(ttl time.Duration) IssueOption

// Request helpers (tymon's auth('api')->attempt/logout/refresh/payload)
func Attempt[T any](r *web.Request, login, password string, opts ...IssueOption) (Token, error) // auth.Validate[T] then Issue
func Logout[T any](r *web.Request) error                  // blacklist the request's token
func RefreshToken[T any](r *web.Request) (Token, error)   // blacklist old, issue new
func ClaimsOf(r *web.Request) (*Claims, bool)             // parsed claims of the current request
func TokenOf(r *web.Request) string                       // raw token the guard used

// Lower-level, for jobs and tests
func (p *Package[T]) Parse(ctx context.Context, raw string) (*Claims, error)
func (p *Package[T]) Invalidate(ctx context.Context, raw string, forever bool) error
func (p *Package[T]) Refresh(ctx context.Context, raw string) (Token, error)

// Middleware
func Authenticate[T any]() web.Middleware                 // auth.Via(guard)
func Optional[T any]() web.Middleware                     // tymon jwt.check
type Refresh[T any] struct{}                              // tymon jwt.refresh
type AuthenticateAndRenew[T any] struct{}                 // tymon jwt.renew

// Optional interfaces on *T
type Identifier interface { JWTIdentifier() string }
type CustomClaimer interface { JWTCustomClaims(ctx context.Context) map[string]any }

// Claims
type Claims struct {
	jwt.RegisteredClaims             // iss, sub, aud, exp, nbf, iat, jti
	Prv    string         `json:"prv,omitempty"`
	Custom map[string]any `json:"-"` // merged into the JSON object on encode/decode
}
func (c *Claims) Get(name string) (any, bool)

// Errors (each has StatusCode() int == 401)
var (
	ErrTokenAbsent      error
	ErrTokenInvalid     error
	ErrTokenExpired     error
	ErrTokenBlacklisted error
	ErrRefreshExpired   error // past the refresh window
	ErrSubjectMismatch  error // prv lock
	ErrUserNotFound     error
)
```

The exact type of the value `auth.Via` returns (written `web.Middleware` above) is **[verify]**.

### How an app uses it

```go
// bootstrap/app.go
Packages: []laravel.Package{jwtauth.New[models.User]()},

// routes/api.go
func API(route *routing.Router, cfg *config.Config) {
	route.Post("/login", tokens.Store)
	route.Middleware(jwtauth.Authenticate[models.User]()).Group(func(route *routing.Router) {
		route.Get("/me", users.Me)
		route.Post("/logout", tokens.Destroy)
		route.Post("/refresh", tokens.Update)
	})
}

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
	return web.JSON(token)
}
```

Inside protected routes, `r.User[models.User]()`, `auth.User`, `auth.Can` work unchanged, because `auth.Via` makes the guard's user the request's user.

---

## 4. Configuration

Read in `Register` from `app.Env()`, then each `configure` func runs, then `validate()` runs. A bad value returns an error from `Register`, so the app refuses to start.

| Field | Env | Default | tymon key | Notes |
|---|---|---|---|---|
| `Secret` | `JWT_SECRET` | `""` | `secret` | Required for HS*. Min 32 bytes, checked at startup |
| `PublicKey` | `JWT_PUBLIC_KEY` | `""` | `keys.public` | PEM contents, or a path prefixed `file://` |
| `PrivateKey` | `JWT_PRIVATE_KEY` | `""` | `keys.private` | Same |
| — | `JWT_PASSPHRASE` | — | `keys.passphrase` | Not supported; startup error if set |
| `Algorithm` | `JWT_ALGO` | `HS256` | `algo` | HS256/384/512, RS256/384/512, ES256/384/512, PS256/384/512, EdDSA |
| `TTL` | `JWT_TTL` (minutes) | `60` | `ttl` | `0` = no `exp`; startup error if `exp` is still in `RequiredClaims` |
| `RefreshTTL` | `JWT_REFRESH_TTL` (minutes) | `20160` | `refresh_ttl` | Window from the *original* `iat` |
| `Leeway` | `JWT_LEEWAY` (seconds) | `0` | `leeway` | |
| `RequiredClaims` | code only | `iss iat exp nbf sub jti` | `required_claims` | |
| `PersistentClaims` | code only | none | `persistent_claims` | Carried over on refresh |
| `LockSubject` | `JWT_LOCK_SUBJECT` | `true` | `lock_subject` | Adds `prv` = hash of T's type name |
| `Issuer` | `JWT_ISSUER` | `APP_URL` from `app.Config()` **[verify field]** | (request URL in tymon) | Fixed value, not per-request. Deliberate change |
| `Audience` | `JWT_AUDIENCE` | `""` | none | Optional; validated when set |
| `BlacklistEnabled` | `JWT_BLACKLIST_ENABLED` | `true` | `blacklist_enabled` | |
| `BlacklistGracePeriod` | `JWT_BLACKLIST_GRACE_PERIOD` (seconds) | `0` | `blacklist_grace_period` | |
| `Sources` | code only | header, query `token`, cookie `token` | parser chain | Order matters; first hit wins |

Startup checks (each a test):
- algorithm unknown
- HS* without secret, or secret < 32 bytes
- RS/ES/PS/EdDSA without a matching key, a key of the wrong type, or a public key that doesn't match the private key (sign and verify a probe token)
- `JWT_PASSPHRASE` set
- `TTL == 0` with `exp` required
- `RefreshTTL < TTL`
- a required claim name that isn't a registered claim

---

## 5. Behavior details (where tymon's semantics are subtle)

**Issue**
- `sub`: `Identifier.JWTIdentifier()` if `*T` implements it, else `auth.ID(auth.WithUser(ctx, user))`.
- `iat`, `nbf` = `date.Now(ctx)`; `exp` = `iat + TTL` unless TTL is 0; `jti` = 16 random bytes, base64url; `iss`, `aud` from config; `prv` when `LockSubject`.
- Merge order: registered claims, then `CustomClaimer`, then `WithClaims`. A custom claim that collides with a registered one returns an error rather than silently overwriting.

**Parse / validate**
- golang-jwt parser options: `jwt.WithValidMethods([cfg.Algorithm])` (no `alg` confusion), `jwt.WithLeeway`, `jwt.WithTimeFunc(func() time.Time { return date.Now(ctx) })`, `jwt.WithIssuer`, `jwt.WithAudience` when set, `jwt.WithIssuedAt()`.
- Required claims checked after parse.
- `prv` must equal this package's hash when `LockSubject`.
- Blacklist check last (it costs a cache read).
- Errors map to the sentinel errors. `jwt.ErrTokenExpired` becomes `ErrTokenExpired`; all other parse failures become `ErrTokenInvalid`, with the cause wrapped for logs.

**Refresh** (tymon `Manager::refresh`)
- Accepts an *expired* token, as long as the signature is valid and `date.Now(ctx) < iat + RefreshTTL`. Otherwise `ErrRefreshExpired`.
- New token keeps `sub`, the original `iat`, and every `PersistentClaims` key. Gets a fresh `jti`, `nbf`, `exp`. Keeping the original `iat` anchors the refresh window to the first login, so tokens can't be refreshed forever.
- Old token is blacklisted (with grace period) when the blacklist is enabled.

**Blacklist** (tymon `Blacklist`)
- Key: `jwtauth:blacklist:<jti>`. Value: unix time the entry takes effect (`now + grace`), or `"forever"`.
- TTL: time until `max(exp, iat + RefreshTTL)` plus 1 minute; after that the token is dead anyway. `forever` uses a long fixed TTL, because Laravel Go requires one: "Every cached value needs a lifetime".
- Write with `cache.Add` so concurrent refreshes of the same token produce a single entry (first writer wins).
- A token is blacklisted when an entry exists and `now >= value`. The grace period lets parallel requests holding the old token finish after one of them refreshed.
- Docs note: `CACHE_STORE=memory` is per-process, so the blacklist won't work across servers. Use `database` (the new-app default) or `redis`.

**Sources** (tymon parsers)
- `Header{Name: "Authorization", Prefix: "bearer"}`: case-insensitive prefix. The default uses `r.BearerToken()`.
- `Query{Key: "token"}`, `Cookie{Name: "token"}`. On `web` routes Laravel Go decrypts cookies automatically; on `api` routes it doesn't. Document this, and drop tymon's `decrypt_cookies`.
- `Input{Key: "token"}` (body) and `RouteParam{Name: "token"}` (`r.PathValue`): opt-in only.
- `Source` interface: `Token(r *web.Request) string`. Users can add their own.

**Middleware**
- `Authenticate[T]()`: `auth.Via(guard)`. Guard: extract, then Parse, then find user by `sub`. Missing token returns `nil, nil` (framework 401). Bad token returns a typed error with `StatusCode() 401` **[verify that guard errors render through the error handler rather than as 500]**.
- `Optional[T]()`: same, but a missing or bad token continues as a guest. Needs a way to attach the user to the request without `auth.Via`'s failure path **[verify; drop from v0.1 if the framework offers none]**.
- `Refresh[T]{}`: refreshes the request's token, calls `next`, sets `Authorization: Bearer <new>` on the response.
- `AuthenticateAndRenew[T]{}`: authenticates, calls `next`, then refreshes and sets the header.
- The guard stores the parsed claims and raw token in the request context, so `ClaimsOf` and `TokenOf` don't parse twice.

**Command: `jwt:secret`**
- Generates 64 random bytes, base64. Flags: `--show` (print only), `--force` (overwrite an existing `JWT_SECRET` without asking). By default writes `JWT_SECRET=` into `.env`, after `c.Confirm` when one exists. `-n` (non-interactive) without `--force` refuses to overwrite.
- Check whether Laravel Go's own `key:generate` exposes an `.env` writer to reuse **[verify]**.

---

## 6. File layout

```
jwtauth/
  go.mod
  jwtauth.go          // Package[T], New, Register, From
  config.go           // Config, fromEnv, validate
  keys.go             // signer/verifier from Config
  claims.go           // Claims, JSON merge of Custom, Get
  manager.go          // Issue, Parse, Refresh, Invalidate
  blacklist.go
  sources.go          // Source + Header/Query/Cookie/Input/RouteParam
  guard.go            // guard func, context stash for claims/token
  middleware.go       // Authenticate, Optional, Refresh, AuthenticateAndRenew
  request.go          // Attempt, Logout, RefreshToken, ClaimsOf, TokenOf
  errors.go
  command_secret.go
  *_test.go           // package jwtauth_test
  internal/testapp/   // newApp helper, test User model + migration
  README.md
  .github/workflows/ci.yml
```

---

## 7. Phases

Each phase ends with `go test ./... -race` and `go vet ./...` passing, and is one PR.

### Phase 0: spike on the real framework (half a day)
Run `go get go.laravel.com` in a throwaway module and read its source in the module cache. Answer every **[verify]** above, in a `NOTES.md` that cites file:line:
1. What type `auth.Via` returns, and what happens when the guard returns a non-nil error (does an error with `StatusCode()` render as 401?).
2. Whether a package can reach the app's registered `UserProvider` to find a user by ID, or must use `model.Find[T]`.
3. Whether `auth.ID(auth.WithUser(ctx, u))` returns the ID for any `T`, and how the framework reads `ID` (reflection on the field name?).
4. How middleware can attach a user without failing (needed for `Optional`).
5. Env API: does `env.Duration` exist, or only `Int`/`Bool`/`String`?
6. `cache.Get`'s exact signature and generic constraints; whether `cache.Add` is atomic on the `database` store.
7. `app.Config()` field holding `APP_URL`.
8. Minimum Go version required by `go.laravel.com` (the docs use `errors.AsType`, which is Go 1.26).
9. Whether a `.env` writer is exported for the `jwt:secret` command.

Exit: every **[verify]** in this plan is resolved, and the plan is updated where the answer changes the design.

### Phase 1: skeleton and config
`go.mod`, `Package[T]`, `New`, `Register` (reads env, runs configure funcs, validates, `app.Services(p)`), `From`, errors. `internal/testapp.New(t, ...)` with sqlite in memory, a `User` model and migration, and `laraveltest.RefreshDatabase`.
Tests: every startup check in §4 returns an error from `laravel.New`; env values reach `Config`; configure funcs override env; `Register` called twice produces the same state.

### Phase 2: keys and signing (pure Go, parallel with Phase 5)
`keys.go`: build a `jwt.SigningMethod` + sign key + verify key from config. PEM parsing for RSA/ECDSA/Ed25519 via `jwt.ParseRSAPrivateKeyFromPEM` etc.; `file://` paths.
Tests: round-trip for every algorithm (generate keys in the test); mismatched key pair fails at startup; `alg: none` and an HS256 token signed with the RSA public key are both rejected.

### Phase 3: claims, issue, parse
`claims.go`, `manager.go` (Issue, Parse).
Tests: issued token contains every required claim; custom claim precedence and collision error; expired after `client.Travel(TTL + 1s)`; leeway accepts a just-expired token; `nbf` in the future rejected; wrong issuer/audience rejected; `prv` mismatch rejected; TTL 0 produces no `exp`.

### Phase 4: blacklist, invalidate, refresh
`blacklist.go`, `Manager.Invalidate`, `Manager.Refresh`.
Tests: invalidated token rejected; grace period lets the old token through until it ends (time travel); refresh of an expired token inside the window works and keeps original `iat` and persistent claims; refresh after the window fails; refreshing the same token twice: second call fails once the grace period ends; blacklist disabled means `Invalidate` is a no-op and refresh doesn't block the old token; blacklist entries expire from the cache after the refresh window.

### Phase 5: token sources (pure, parallel with Phase 2)
`sources.go`.
Tests: each source; chain order; header prefix case-insensitivity; empty values ignored.

### Phase 6: guard, middleware, request helpers
`guard.go`, `middleware.go`, `request.go`. End-to-end through `laraveltest` using `client.WithToken(...)`. `ActingAs` skips guards, so it can't test this.
Tests: `/me` with a valid token returns the user; missing token 401; expired 401 with the expired message; blacklisted 401; deleted user 401; `Attempt` with wrong password returns the framework's validation error (422); `Logout` then reuse 401; `Refresh` middleware sets the header and the new token works; `AuthenticateAndRenew`; `Optional` if kept; `r.User` and `auth.User(ctx)` return the guard's user in handlers.

### Phase 7: `jwt:secret` command
Tests: `--show` prints and writes nothing; writes to a temp `.env`; refuses to overwrite without `--force` under `-n`.

### Phase 8: release
README: install, the routes example from §3, configuration table, the cache-store warning, differences from tymon (a short table: no facades, no passphrase, fixed issuer, one user type). CI: Go matrix (minimum from Phase 0 and latest), `go vet`, `staticcheck`, `go test -race`. Tag `v0.1.0`.

---

## 8. Risks

- **Framework churn.** Laravel Go is 0.x and one day old. Pin `go.laravel.com` to an exact version in `go.mod`; CI runs against that version plus `@latest` (non-blocking) to catch breaks early.
- **Guard error handling.** If `auth.Via` turns every guard error into a 500, the guard must return `nil, nil` for bad tokens and we lose tymon's specific messages. That only changes response bodies, but decide it in Phase 0.
- **Blacklist on the memory store** silently fails across processes. A startup warning via `slog` when the blacklist is on and the cache store is `memory` **[verify the store name is readable from `app.Config()`]**.
- **Docs prefer opaque tokens.** Laravel Go's auth docs steer API auth to hashed opaque tokens. The README states when JWT is the better fit (stateless verification across services, no DB read per request apart from the user lookup) and when it isn't.

---

## 9. Execution

Phases 2 and 5 don't depend on the framework and can run in parallel after Phase 1. Phases 3 → 4 → 6 are sequential. Phase 7 depends only on Phase 1. One branch and PR per phase, merged in order.
