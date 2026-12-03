package jwtauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.laravel.com/console"
)

// secretLine matches a line of a .env file that sets JWT_SECRET. Group 1 is
// the line's `export` prefix, which a replacement keeps. The value stops
// before \r so a CRLF file keeps its line endings.
var secretLine = regexp.MustCompile(`(?m)^([ \t]*(?:export[ \t]+)?)JWT_SECRET[ \t]*=([^\r\n]*)`)

// secretCommand is `laravel jwt:secret`, which generates JWT_SECRET.
type secretCommand struct {
	basePath string
	show     bool
	force    bool
}

func (*secretCommand) Name() string        { return "jwt:secret" }
func (*secretCommand) Description() string { return "Generate the JWT_SECRET that signs tokens" }

func (s *secretCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&s.show, "show", false, "Print the secret without changing .env")
	flags.BoolVar(&s.force, "force", false, "Replace an existing secret without asking, invalidating every issued token")
}

func (s *secretCommand) Run(ctx context.Context, c *console.Console) error {
	raw := make([]byte, 64)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	secret := base64.StdEncoding.EncodeToString(raw)

	if s.show {
		c.Line(secret)

		return nil
	}

	// An empty basePath joins to a relative path, which is the working directory.
	path := filepath.Join(s.basePath, ".env")
	contents, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		contents, err = os.ReadFile(filepath.Join(s.basePath, ".env.example"))
		if errors.Is(err, fs.ErrNotExist) {
			contents, err = nil, nil
		}
	}
	if err != nil {
		return err
	}
	updated := string(contents)

	if !s.force && hasSecret(updated) {
		if c.Input == nil {
			return errors.New("JWT_SECRET is already set; pass `--force` to replace it, which invalidates every issued token")
		}

		overwrite, err := c.Confirm(ctx, "JWT_SECRET is already set. Replacing it invalidates every issued token. Continue?", false)
		if err != nil {
			return err
		}
		if !overwrite {
			c.Info("No changes were made to JWT_SECRET.")

			return nil
		}
	}

	if secretLine.MatchString(updated) {
		updated = secretLine.ReplaceAllString(updated, "${1}JWT_SECRET="+secret)
	} else {
		if updated != "" && !strings.HasSuffix(updated, "\n") {
			updated += "\n"
		}
		updated += "JWT_SECRET=" + secret + "\n"
	}

	// 0o600 applies to a new file only; WriteFile keeps an existing file's mode.
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		return err
	}

	c.Success("JWT_SECRET set.")

	return nil
}

// hasSecret reports whether env sets JWT_SECRET to something other than an
// empty (or quoted-empty) value.
func hasSecret(env string) bool {
	for _, match := range secretLine.FindAllStringSubmatch(env, -1) {
		value := strings.TrimSpace(match[2])
		if strings.HasPrefix(value, "#") {
			continue
		}
		if strings.Trim(value, `"'`) != "" {
			return true
		}
	}

	return false
}
