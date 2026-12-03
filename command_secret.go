package jwtauth

import (
	"context"
	"errors"

	"go.laravel.com/console"
)

// secretCommand is `laravel jwt:secret`, which generates JWT_SECRET.
type secretCommand struct {
	basePath string
	show     bool
	force    bool
}

func (*secretCommand) Name() string        { return "jwt:secret" }
func (*secretCommand) Description() string { return "Generate the JWT_SECRET that signs tokens" }

func (s *secretCommand) Run(ctx context.Context, c *console.Console) error {
	return errors.New("jwtauth: jwt:secret is not implemented")
}
