# Contributing

Thanks for helping. Small, focused, tested changes get merged fastest.

## Before you start

- **Bugs:** open an issue with the Go and `go.laravel.com` versions, your `JWT_*` settings (no secrets), and the smallest code that reproduces it.
- **Features:** open an issue first. A short discussion saves a rejected PR.
- **Security issues:** don't open a public issue. Report them privately through [GitHub security advisories](https://github.com/jakubhomoly/jwtauth/security/advisories/new).

## Setup

```sh
git clone https://github.com/jakubhomoly/jwtauth.git
cd jwtauth
go test ./...
```

Requires Go 1.27+. Tests use in-memory SQLite, so no services are needed.

## Before you open a PR

Run what CI runs:

```sh
gofmt -l .        # must print nothing
go vet ./...
go test -race ./...
```

## Guidelines

- **One change per PR.** Don't mix a fix with refactors or reformatting.
- **Test the behavior.** A bug fix comes with a test that fails without it. Prefer end-to-end tests through `internal/testapp` for anything a request touches.
- **Use the app clock.** Read time with `date.Now(ctx)`, and test expiry with `client.Travel`, never `time.Sleep`.
- **No new dependencies** without discussing it in an issue first.
- **Keep the public API small.** Every exported identifier needs a doc comment and a reason to exist.
- **Match the code around you.** Comments explain why, not what.
- **Fail at startup.** A setting that can't work should make `Register` return an error, not fail on the first request.
- **Write clear commits.** Imperative subject line, with the why in the body when it isn't obvious.

## Scope

jwtauth follows tymon/jwt-auth's behavior where it makes sense in Go, and Laravel Go's conventions everywhere else. Laravel Go is still 0.x, so a PR that tracks a framework change is welcome.
