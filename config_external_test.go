package jwtauth_test

import (
	"strings"
	"testing"

	"github.com/jakubhomoly/jwtauth"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
)

type user struct{ ID int64 }

func TestStartupRejectsInvalidConfig(t *testing.T) {
	appConfig := config.FromEnv(config.NewEnv(map[string]string{
		"APP_ENV":        string(config.Testing),
		"APP_KEY":        crypt.GenerateKey(crypt.AES256CBC),
		"CACHE_STORE":    "memory",
		"SESSION_DRIVER": "memory",
		"FEATURE_STORE":  "memory",
	}))
	_, err := laravel.New(laravel.Options{
		Config:   appConfig,
		Env:      config.NewEnv(map[string]string{"JWT_ALGO": "HS256", "JWT_SECRET": "too short"}),
		Packages: []laravel.Package{jwtauth.New[user]()},
	})
	if err == nil || !strings.Contains(err.Error(), "JWT_SECRET") {
		t.Fatalf("laravel.New error = %v, want error mentioning JWT_SECRET", err)
	}
}
