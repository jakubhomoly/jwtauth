// Package jwtauth authenticates Laravel Go API requests with JSON Web Tokens.
//
// Install it for your user type in bootstrap/app.go:
//
//	Packages: []laravel.Package{jwtauth.New[models.User]()},
//
// then protect API routes with [Authenticate]:
//
//	route.Middleware(jwtauth.Authenticate[models.User]()).Get("/me", users.Me)
package jwtauth

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	laravel "go.laravel.com"
)

// Package issues, parses, refreshes, and invalidates tokens for users of
// type T. Install it with laravel.Options.Packages, and reach it from a
// context with [From].
type Package[T any] struct {
	// configure is set on the value New returns; the rest on the value
	// Register installs.
	configure []func(cfg *Config[T])

	cfg  Config[T]
	keys keyset
	// prv is the subject-lock claim for T, set when Config.LockSubject is on.
	prv string
}

// New returns the package for user type T. Each configure function changes
// the settings that the package read from the environment.
func New[T any](configure ...func(cfg *Config[T])) *Package[T] {
	return &Package[T]{configure: configure}
}

// Register installs the package in an application. It reads the JWT_*
// settings, applies the configure functions, and refuses to start the
// application when a setting is invalid.
func (p *Package[T]) Register(app *laravel.Registrar) error {
	cfg, err := configFromEnv[T](app.Env(), app.Config())
	if err != nil {
		return err
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	// The discard store accepts writes and never returns them, so logout and
	// refresh would report success while old tokens keep working.
	if cfg.BlacklistEnabled && app.Config().Cache.Store == "discard" {
		return errors.New("jwtauth: CACHE_STORE=discard can't hold the token blacklist: use another store, or set JWT_BLACKLIST_ENABLED=false")
	}
	keys, err := loadKeys(cfg)
	if err != nil {
		return err
	}

	// Each application gets its own value, so building a second app from the
	// same options can't swap the keys of one that is already serving.
	installed := &Package[T]{cfg: cfg, keys: keys}
	if cfg.LockSubject {
		installed.prv = subjectLock[T]()
	}

	app.Services(installed)
	app.Commands(&secretCommand{basePath: app.Config().App.BasePath})

	return nil
}

// From returns the package that ctx's application installed for T. It panics
// when the application didn't list jwtauth.New[T]() in its packages.
func From[T any](ctx context.Context) *Package[T] {
	return laravel.ServicesOf[*Package[T]](ctx)
}

// subjectLock returns the prv claim for T: a hash of its type, so a token
// issued for one user type is rejected by a package installed for another.
func subjectLock[T any]() string {
	return sha1Hex(fmt.Sprintf("%s.%s", reflect.TypeFor[T]().PkgPath(), reflect.TypeFor[T]().Name()))
}
