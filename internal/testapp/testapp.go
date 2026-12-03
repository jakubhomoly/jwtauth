// Package testapp builds a Laravel application for JWT integration tests.
package testapp

import (
	"context"
	"testing"
	"time"

	"github.com/jakubhomoly/jwtauth"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

// User is the database model used by Laravel's default users provider.
type User struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Email         string    `json:"email"`
	Password      string    `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// New starts a test application with its own in-memory users table.
func New(t testing.TB, configure func(*jwtauth.Config[User]), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	options := []laraveltest.Option{
		laraveltest.Env(map[string]string{
			"APP_URL":      "http://localhost",
			"DATABASE_URL": "sqlite::memory:",
			"JWT_SECRET":   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}),
		laraveltest.RefreshDatabase,
	}
	pkg := jwtauth.New[User]()
	if configure != nil {
		pkg = jwtauth.New(configure)
	}

	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: []db.Migration{{Name: "create_users_table", Run: createUsers}},
		Packages:   []laravel.Package{pkg},
		Routes:     laravel.Routes{APIPrefix: "/", API: routes},
	}, append(options, with...)...)
}

func createUsers(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
}

// CreateUser inserts a user whose password Laravel can validate.
func CreateUser(t testing.TB, client *laraveltest.Client, email, password string) User {
	t.Helper()

	ctx := client.Context()
	hashed, err := hash.Make(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	user := User{Name: "Test User", Email: email, Password: hashed}
	if err := model.Create(ctx, &user); err != nil {
		t.Fatal(err)
	}

	return user
}

func routes(route *routing.Router, _ *config.Config) {
	authenticated := route.Middleware(jwtauth.Authenticate[User]())
	authenticated.Get("/me", me)
	authenticated.Get("/claims", claims)

	route.Post("/login", login)
	route.Post("/logout", logout)
	route.Post("/refresh", refresh)
	route.Middleware(jwtauth.Optional[User]()).Get("/maybe", maybe)
	route.Middleware(jwtauth.AuthenticateAndRenew[User]{}).Get("/renewing", me)
	route.Middleware(jwtauth.Refresh[User]{}).Get("/refreshing", me)
}

func login(r *web.Request) *web.Response {
	var form struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := r.BindInto(&form); err != nil {
		return web.Fail(err)
	}
	token, err := jwtauth.Attempt[User](r, form.Email, form.Password)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(token)
}

func me(r *web.Request) *web.Response {
	return web.JSON(r.User[User]())
}

func claims(r *web.Request) *web.Response {
	claims, ok := jwtauth.ClaimsOf(r)

	return web.JSON(map[string]any{"found": ok, "claims": claims, "raw": jwtauth.TokenOf(r)})
}

func logout(r *web.Request) *web.Response {
	if err := jwtauth.Logout[User](r); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}

func refresh(r *web.Request) *web.Response {
	token, err := jwtauth.RefreshToken[User](r)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(token)
}

func maybe(r *web.Request) *web.Response {
	if user := r.User[User](); user != nil {
		return web.JSON(user)
	}

	return web.JSON(map[string]bool{"guest": true})
}
