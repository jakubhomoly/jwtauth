package jwtauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.laravel.com/console"
)

// runSecret runs the command against dir. A nil stdin makes the run
// non-interactive, the same as the -n flag.
func runSecret(t *testing.T, dir string, stdin *strings.Reader, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	cmd := &secretCommand{basePath: dir}
	flags := flag.NewFlagSet(cmd.Name(), flag.ContinueOnError)
	cmd.Flags(flags)
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	var c *console.Console
	if stdin == nil {
		c = console.New(nil, &out, &errOut)
	} else {
		c = console.New(stdin, &out, &errOut)
	}
	err = cmd.Run(context.Background(), c)

	return out.String(), errOut.String(), err
}

func writeEnv(t *testing.T, dir, contents string) string {
	t.Helper()

	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(contents), 0o640); err != nil {
		t.Fatal(err)
	}

	return path
}

func readEnv(t *testing.T, dir string) string {
	t.Helper()

	contents, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}

	return string(contents)
}

// secretIn extracts the JWT_SECRET value from env and checks it is 64 bytes
// of standard base64.
func secretIn(t *testing.T, env string) string {
	t.Helper()

	match := regexp.MustCompile(`(?m)^JWT_SECRET=(.*)$`).FindStringSubmatch(env)
	if match == nil {
		t.Fatalf("no JWT_SECRET line in %q", env)
	}
	raw, err := base64.StdEncoding.DecodeString(match[1])
	if err != nil {
		t.Fatalf("secret %q is not standard base64: %v", match[1], err)
	}
	if len(raw) != 64 {
		t.Fatalf("secret decodes to %d bytes, want 64", len(raw))
	}

	return match[1]
}

func TestSecretCommandIdentity(t *testing.T) {
	cmd := &secretCommand{}
	if cmd.Name() != "jwt:secret" {
		t.Errorf("Name() = %q", cmd.Name())
	}
	if cmd.Description() == "" {
		t.Error("Description() is empty")
	}
}

func TestSecretShowChangesNothing(t *testing.T) {
	dir := t.TempDir()
	const env = "APP_NAME=Demo\nJWT_SECRET=old\n"
	writeEnv(t, dir, env)

	stdout, _, err := runSecret(t, dir, nil, "--show")
	if err != nil {
		t.Fatal(err)
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout))
	if err != nil || len(raw) != 64 {
		t.Errorf("stdout %q is not a 64-byte base64 secret (err %v)", stdout, err)
	}
	if got := readEnv(t, dir); got != env {
		t.Errorf(".env changed to %q", got)
	}
}

func TestSecretShowWithoutEnvCreatesNothing(t *testing.T) {
	dir := t.TempDir()

	if _, _, err := runSecret(t, dir, nil, "--show"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); !os.IsNotExist(err) {
		t.Errorf(".env exists after --show: %v", err)
	}
}

func TestSecretShowIsRandom(t *testing.T) {
	first, _, _ := runSecret(t, t.TempDir(), nil, "--show")
	second, _, _ := runSecret(t, t.TempDir(), nil, "--show")
	if first == second {
		t.Errorf("two runs printed the same secret %q", first)
	}
}

func TestSecretAppendsWhenAbsent(t *testing.T) {
	tests := []struct {
		name   string
		before string
		prefix string
	}{
		{"newline-terminated file", "APP_NAME=Demo\nAPP_ENV=local\n", "APP_NAME=Demo\nAPP_ENV=local\n"},
		{"file without trailing newline", "APP_NAME=Demo", "APP_NAME=Demo\n"},
		{"empty file", "", ""},
		{"commented-out secret", "# JWT_SECRET=old\n", "# JWT_SECRET=old\n"},
		{"similarly named key", "OTHER_JWT_SECRET=keep\n", "OTHER_JWT_SECRET=keep\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeEnv(t, dir, tt.before)

			_, stderr, err := runSecret(t, dir, nil)
			if err != nil {
				t.Fatal(err)
			}

			got := readEnv(t, dir)
			if !strings.HasPrefix(got, tt.prefix+"JWT_SECRET=") || !strings.HasSuffix(got, "\n") {
				t.Errorf(".env = %q, want %q followed by a JWT_SECRET line", got, tt.prefix)
			}
			secretIn(t, got)
			if !strings.Contains(stderr, "JWT_SECRET set") {
				t.Errorf("no success line in %q", stderr)
			}
		})
	}
}

func TestSecretCreatesMissingEnv(t *testing.T) {
	dir := t.TempDir()

	if _, _, err := runSecret(t, dir, nil); err != nil {
		t.Fatal(err)
	}

	got := readEnv(t, dir)
	if strings.Count(got, "\n") != 1 {
		t.Errorf(".env = %q, want a single line", got)
	}
	secretIn(t, got)

	info, err := os.Stat(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf(".env mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestSecretSeedsMissingEnvFromExample(t *testing.T) {
	dir := t.TempDir()
	const example = "APP_NAME=Demo\nJWT_SECRET=\n"
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte(example), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runSecret(t, dir, nil); err != nil {
		t.Fatal(err)
	}

	got := readEnv(t, dir)
	if !strings.HasPrefix(got, "APP_NAME=Demo\nJWT_SECRET=") || strings.Count(got, "JWT_SECRET") != 1 {
		t.Errorf(".env = %q", got)
	}
	secretIn(t, got)
}

func TestSecretReplacesLineInPlace(t *testing.T) {
	tests := []struct {
		name    string
		before  string
		pre     string
		post    string
		secrets int
	}{
		{"empty value", "A=1\nJWT_SECRET=\nB=2\n", "A=1\n", "\nB=2\n", 1},
		{"quoted empty value", "A=1\nJWT_SECRET=\"\"\nB=2\n", "A=1\n", "\nB=2\n", 1},
		{"commented empty value", "A=1\nJWT_SECRET= # set me\nB=2\n", "A=1\n", "\nB=2\n", 1},
		{"export prefix kept", "A=1\nexport JWT_SECRET=\nB=2\n", "A=1\nexport ", "\nB=2\n", 1},
		{"spaces around equals", "A=1\nJWT_SECRET =\nB=2\n", "A=1\n", "\nB=2\n", 1},
		{"CRLF endings kept", "A=1\r\nJWT_SECRET=\r\nB=2\r\n", "A=1\r\n", "\r\nB=2\r\n", 1},
		{"last line without newline", "A=1\nJWT_SECRET=", "A=1\n", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeEnv(t, dir, tt.before)

			if _, _, err := runSecret(t, dir, nil); err != nil {
				t.Fatal(err)
			}

			got := readEnv(t, dir)
			if !strings.HasPrefix(got, tt.pre+"JWT_SECRET=") || !strings.HasSuffix(got, tt.post) {
				t.Fatalf(".env = %q, want prefix %q and suffix %q", got, tt.pre, tt.post)
			}
			if n := strings.Count(got, "JWT_SECRET"); n != tt.secrets {
				t.Errorf("%d JWT_SECRET lines in %q", n, got)
			}
			secretIn(t, strings.TrimPrefix(got, tt.pre))
		})
	}
}

func TestSecretOverwritePrompt(t *testing.T) {
	const before = "A=1\nJWT_SECRET=old\nB=2\n"

	tests := []struct {
		name      string
		answer    string
		overwrite bool
	}{
		{"yes", "y\n", true},
		{"full yes", "yes\n", true},
		{"no", "n\n", false},
		{"empty answer defaults to no", "\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeEnv(t, dir, before)

			_, _, err := runSecret(t, dir, strings.NewReader(tt.answer))
			if err != nil {
				t.Fatal(err)
			}

			got := readEnv(t, dir)
			if !tt.overwrite {
				if got != before {
					t.Errorf(".env changed to %q", got)
				}

				return
			}
			if !strings.HasPrefix(got, "A=1\nJWT_SECRET=") || !strings.HasSuffix(got, "\nB=2\n") || strings.Contains(got, "old") {
				t.Errorf(".env = %q", got)
			}
			secretIn(t, got)
		})
	}
}

func TestSecretNonInteractiveRefusesWithoutForce(t *testing.T) {
	dir := t.TempDir()
	const before = "JWT_SECRET=old\n"
	writeEnv(t, dir, before)

	_, _, err := runSecret(t, dir, nil)
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, want an error naming --force", err)
	}
	if got := readEnv(t, dir); got != before {
		t.Errorf(".env changed to %q", got)
	}
}

func TestSecretForceOverwritesWithoutAsking(t *testing.T) {
	for _, tt := range []struct {
		name  string
		stdin *strings.Reader
	}{
		{"non-interactive", nil},
		{"interactive, answer never read", strings.NewReader("n\n")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeEnv(t, dir, "A=1\nJWT_SECRET=old\nB=2\n")

			if _, _, err := runSecret(t, dir, tt.stdin, "--force"); err != nil {
				t.Fatal(err)
			}

			got := readEnv(t, dir)
			if !strings.HasPrefix(got, "A=1\nJWT_SECRET=") || !strings.HasSuffix(got, "\nB=2\n") || strings.Contains(got, "old") {
				t.Errorf(".env = %q", got)
			}
			secretIn(t, got)
		})
	}
}

func TestSecretKeepsFileMode(t *testing.T) {
	dir := t.TempDir()
	path := writeEnv(t, dir, "JWT_SECRET=\n")
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runSecret(t, dir, nil); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf(".env mode = %v, want 0640", info.Mode().Perm())
	}
}

func TestSecretEmptyBasePathUsesWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	if _, _, err := runSecret(t, "", nil); err != nil {
		t.Fatal(err)
	}
	secretIn(t, readEnv(t, dir))
}
