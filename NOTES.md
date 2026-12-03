# Framework notes (go.laravel.com v0.1.1)

Phase 0 findings from reading the module source. They override PLAN.md where they differ.

- `auth.Via[U](func(*web.Request) (*U, error)) web.Middleware` (`auth/middleware.go`). A non-nil guard error goes to `web.Fail(err)`; an error with a `StatusCode() int` method renders with that status (`web.StatusOf`). A `nil, nil` guard result fails with `auth.ErrUnauthenticated` (401 for JSON, redirect to `login` for browsers).
- `auth.ActingAs` in tests (`client.ActingAs`) skips the guard entirely. End-to-end tests must use `client.WithToken(token)`.
- The application's `laravel.Options.Users` provider is **not reachable** from a package: `usersOf` and `internal/scope` are unexported. Hence `Config[T].Users auth.Users[T]`, defaulting to `auth.ModelUsers[T]{}`. `auth.Validate[U]` does use the app's provider, so `Attempt` stays correct.
- `auth.ID(ctx)` reads the user's `ID` field by reflection (`fieldsOf(user).id()`). `auth.ID(auth.WithUser(ctx, user))` returns a user's ID as text for any `T` with an `ID` field.
- `auth.WithUser[U](ctx, user)` installs a guard holding `user` (nil = guest), marked "acting". `r.User`, `auth.User`, `auth.Check` then work. Used for `Optional`: `next(r.WithContext(auth.WithUser(r.Context(), user)))`.
- `web.Request.WithContext(ctx) *web.Request` exists.
- Time: `date.Now(ctx)` follows the test client's clock (`client.Travel`, `TravelTo`, `Freeze`).
- Cache: `cache.Add(ctx, key, value any, ttl) (bool, error)`, `cache.Get[T](ctx, key) (T, bool, error)`, `cache.Has`, `cache.Forget`, `cache.Put`. TTL is required. `config.Config.Cache.Store` names the store (`memory`, `database`, `redis`, `failover`, `discard`).
- Env: `config.Env` has `String`, `Bool`, `Int`, `List`, `Lookup`, `Require`, `Value[T](name, fallback, parse)`. No `Duration`. Invalid values are recorded and reported by the framework at startup (`env.Err()`).
- `config.Config.App.URL` (APP_URL) and `App.BasePath` (APP_BASE_PATH).
- Commands: `laravel.Command` = `Name`, `Description`, `Run(ctx, *console.Console) error`; optional `Flags(*flag.FlagSet)`, `Arguments() []laravel.Argument`. `console.Console` has `Confirm(ctx, q, fallback)`, `Info`, `Line`, `Error`, `Success`. The built-in `key:generate` writes `.env` with unexported code, so `jwt:secret` has its own writer.
- Test client: `laraveltest.New(t, laravel.Options{...}, with...)`, `client.Command(line)`, `client.Context()`, `client.WithToken`, `client.Travel`. SQLite driver is pure Go (`go.laravel.com/db/sqlite`, modernc).
- Go 1.27 is required by `go.laravel.com`. `golang-jwt/jwt/v5` v5.4.0.
