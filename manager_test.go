package jwtauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// payload decodes raw's claims as the JSON object on the wire.
func payload(t *testing.T, raw string) map[string]any {
	t.Helper()

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q has %d parts", raw, len(parts))
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}

	return object
}

func TestIssueContainsEveryRequiredClaim(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	ctx, now := client.Context(), client.Now()

	token := issue(t, ctx, p, &testUser{ID: 42})

	if token.TokenType != "bearer" || token.ExpiresIn != 3600 {
		t.Errorf("token = %+v, want bearer expiring in 3600", token)
	}
	object := payload(t, token.AccessToken)
	for _, name := range append(p.cfg.RequiredClaims, "prv") {
		if _, ok := object[name]; !ok {
			t.Errorf("token lacks %q: %v", name, object)
		}
	}
	if _, ok := object["aud"]; ok {
		t.Errorf("token has aud without Config.Audience: %v", object)
	}

	claims, err := p.Parse(ctx, token.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "42" || claims.Issuer != testIssuer || claims.Prv != subjectLock[testUser]() {
		t.Errorf("sub, iss, prv = %q, %q, %q", claims.Subject, claims.Issuer, claims.Prv)
	}
	if !claims.IssuedAt.Equal(now) || !claims.NotBefore.Equal(now) || !claims.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("iat, nbf, exp = %v, %v, %v; now %v", claims.IssuedAt, claims.NotBefore, claims.ExpiresAt, now)
	}
	if jti, err := base64.RawURLEncoding.DecodeString(claims.ID); err != nil || len(jti) != 16 {
		t.Errorf("jti %q isn't 16 base64url bytes", claims.ID)
	}
	if other := issue(t, ctx, p, &testUser{ID: 42}); unverified(t, other.AccessToken).ID == claims.ID {
		t.Error("two tokens share a jti")
	}
}

func TestIssueTruncatesTimesToTheSecond(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	client.Travel(700 * time.Millisecond)

	claims := unverified(t, issue(t, client.Context(), p, &testUser{ID: 1}).AccessToken)

	want := client.Now().Truncate(time.Second)
	if !claims.IssuedAt.Equal(want) || !claims.ExpiresAt.Equal(want.Add(time.Hour)) {
		t.Errorf("iat, exp = %v, %v; want %v and an hour later", claims.IssuedAt, claims.ExpiresAt, want)
	}
}

func TestIssueSetsAudience(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.Audience = "api" })

	claims, err := p.Parse(client.Context(), issue(t, client.Context(), p, &testUser{ID: 1}).AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if aud, _ := claims.Get("aud"); len(aud.([]string)) != 1 || aud.([]string)[0] != "api" {
		t.Errorf("aud = %v, want [api]", aud)
	}
}

func TestIssueUsesIdentifier(t *testing.T) {
	t.Parallel()
	p, client := newPackageFor[claimingUser](t, nil, nil)

	token := issue(t, client.Context(), p, &claimingUser{ID: 7, Handle: "alice"})

	if sub := unverified(t, token.AccessToken).Subject; sub != "alice" {
		t.Errorf("sub = %q, want the identifier alice rather than the ID", sub)
	}
}

func TestIssueRejectsEmptySubject(t *testing.T) {
	t.Parallel()
	p, client := newPackageFor[claimingUser](t, nil, nil)

	if _, err := p.Issue(client.Context(), &claimingUser{ID: 7}); err == nil {
		t.Error("Issue succeeded for a user with an empty identifier")
	}
}

func TestIssueCustomClaimPrecedence(t *testing.T) {
	t.Parallel()
	p, client := newPackageFor[claimingUser](t, nil, nil)
	user := &claimingUser{Handle: "alice", Claims: map[string]any{"role": "member", "team": "core"}}

	token := issue(t, client.Context(), p, user, WithClaims(map[string]any{"role": "admin"}))

	claims, err := p.Parse(client.Context(), token.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if role, _ := claims.Get("role"); role != "admin" {
		t.Errorf("role = %v, want WithClaims to win over JWTCustomClaims", role)
	}
	if team, _ := claims.Get("team"); team != "core" {
		t.Errorf("team = %v, want core", team)
	}
}

func TestIssueRejectsCustomClaimCollisions(t *testing.T) {
	t.Parallel()
	p, client := newPackageFor[claimingUser](t, nil, nil)

	cases := map[string]struct {
		user *claimingUser
		opts []IssueOption
	}{
		"WithClaims sub":      {&claimingUser{Handle: "a"}, []IssueOption{WithClaims(map[string]any{"sub": "admin"})}},
		"WithClaims prv":      {&claimingUser{Handle: "a"}, []IssueOption{WithClaims(map[string]any{"prv": "x"})}},
		"JWTCustomClaims exp": {&claimingUser{Handle: "a", Claims: map[string]any{"exp": 0}}, nil},
	}
	for name, c := range cases {
		if _, err := p.Issue(client.Context(), c.user, c.opts...); err == nil {
			t.Errorf("%s: Issue succeeded", name)
		}
	}
}

func TestIssueWithTTL(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)

	token := issue(t, client.Context(), p, &testUser{ID: 1}, WithTTL(5*time.Minute))

	if token.ExpiresIn != 300 {
		t.Errorf("ExpiresIn = %d, want 300", token.ExpiresIn)
	}
	if exp := unverified(t, token.AccessToken).ExpiresAt; !exp.Equal(client.Now().Add(5 * time.Minute)) {
		t.Errorf("exp = %v, want five minutes from now", exp)
	}
	if _, err := p.Issue(client.Context(), &testUser{ID: 1}, WithTTL(-time.Second)); err == nil {
		t.Error("Issue accepted a negative TTL")
	}
}

func TestIssueWithoutTTLNeverExpires(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) {
		cfg.TTL = 0
		cfg.RequiredClaims = []string{"iss", "iat", "nbf", "sub", "jti"}
	})

	token := issue(t, client.Context(), p, &testUser{ID: 1})

	if token.ExpiresIn != 0 {
		t.Errorf("ExpiresIn = %d, want 0", token.ExpiresIn)
	}
	if _, ok := payload(t, token.AccessToken)["exp"]; ok {
		t.Error("token has exp with a zero TTL")
	}
	client.Travel(10 * 365 * 24 * time.Hour)
	if _, err := p.Parse(client.Context(), token.AccessToken); err != nil {
		t.Errorf("Parse after ten years: %v", err)
	}
}

func TestIssueFailsWithoutSigningKey(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	p.keys.signKey = nil

	if _, err := p.Issue(client.Context(), &testUser{ID: 1}); err == nil {
		t.Error("Issue succeeded with a verify-only keyset")
	}
}

func TestParseRejectsAbsentToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)

	if _, err := p.Parse(client.Context(), ""); !errors.Is(err, ErrTokenAbsent) {
		t.Errorf("Parse(\"\") = %v, want ErrTokenAbsent", err)
	}
}

func TestParseExpiredToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	token := issue(t, client.Context(), p, &testUser{ID: 1})

	client.Travel(time.Hour - time.Second)
	if _, err := p.Parse(client.Context(), token.AccessToken); err != nil {
		t.Fatalf("Parse a second before exp: %v", err)
	}
	client.Travel(2 * time.Second)
	_, err := p.Parse(client.Context(), token.AccessToken)
	if !errors.Is(err, ErrTokenExpired) || errors.Is(err, ErrTokenInvalid) {
		t.Errorf("Parse after exp = %v, want only ErrTokenExpired", err)
	}
}

func TestParseLeewayAcceptsJustExpiredToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.Leeway = 5 * time.Second })
	token := issue(t, client.Context(), p, &testUser{ID: 1})

	client.Travel(time.Hour + 4*time.Second)
	if _, err := p.Parse(client.Context(), token.AccessToken); err != nil {
		t.Fatalf("Parse inside the leeway: %v", err)
	}
	client.Travel(time.Second)
	if _, err := p.Parse(client.Context(), token.AccessToken); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Parse past the leeway = %v, want ErrTokenExpired", err)
	}
}

func TestParseRejectsInvalidTokens(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	now := client.Now()

	tampered := issue(t, client.Context(), p, &testUser{ID: 1}).AccessToken
	at := len(tampered) - 10
	flipped := byte('A')
	if tampered[at] == 'A' {
		flipped = 'B'
	}
	tampered = tampered[:at] + string(flipped) + tampered[at+1:]

	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims(p, now)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	hs384, err := jwt.NewWithClaims(jwt.SigningMethodHS384, validClaims(p, now)).SignedString([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims(p, now)).SignedString([]byte(testSecret + "-other"))
	if err != nil {
		t.Fatal(err)
	}

	with := func(change func(c *Claims)) string {
		claims := validClaims(p, now)
		change(claims)

		return signed(t, p, claims)
	}
	cases := map[string]string{
		"malformed":          "not.a.token",
		"tampered signature": tampered,
		"alg none":           none,
		"HS384":              hs384,
		"other secret":       otherKey,
		"future nbf":         with(func(c *Claims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Minute)) }),
		"future iat":         with(func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(now.Add(time.Minute)) }),
		"wrong issuer":       with(func(c *Claims) { c.Issuer = "https://evil.test" }),
		"missing jti":        with(func(c *Claims) { c.ID = "" }),
		"missing exp":        with(func(c *Claims) { c.ExpiresAt = nil }),
		"missing sub":        with(func(c *Claims) { c.Subject = "" }),
	}
	if _, err := p.Parse(client.Context(), signed(t, p, validClaims(p, now))); err != nil {
		t.Fatalf("the unchanged claims don't parse: %v", err)
	}
	for name, raw := range cases {
		_, err := p.Parse(client.Context(), raw)
		if !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: Parse = %v, want ErrTokenInvalid", name, err)
		}
	}
}

func TestParseWrongIssuerOrAudience(t *testing.T) {
	t.Parallel()
	_, client := newTestPackage(t, nil)
	ctx := client.Context()
	with := func(change func(cfg *Config[testUser])) *Package[testUser] {
		p, _ := newTestPackage(t, change)

		return p
	}

	issuedFor := func(p *Package[testUser]) string { return issue(t, ctx, p, &testUser{ID: 1}).AccessToken }
	cases := map[string]struct{ issuer, parser *Package[testUser] }{
		"issuer":           {with(func(cfg *Config[testUser]) { cfg.Issuer = "https://other.test" }), with(nil)},
		"audience":         {with(func(cfg *Config[testUser]) { cfg.Audience = "web" }), with(func(cfg *Config[testUser]) { cfg.Audience = "api" })},
		"missing audience": {with(nil), with(func(cfg *Config[testUser]) { cfg.Audience = "api" })},
	}
	for name, c := range cases {
		if _, err := c.parser.Parse(ctx, issuedFor(c.issuer)); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: Parse = %v, want ErrTokenInvalid", name, err)
		}
	}
}

func TestParseRejectsAnotherUserType(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	other, _ := newPackageFor[claimingUser](t, nil, nil)

	token := issue(t, client.Context(), other, &claimingUser{Handle: "1"})

	if _, err := p.Parse(client.Context(), token.AccessToken); !errors.Is(err, ErrSubjectMismatch) {
		t.Errorf("Parse = %v, want ErrSubjectMismatch", err)
	}
}

func TestUserForFindsTheSubject(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)

	user, err := p.userFor(client.Context(), &Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: "1"}})
	if err != nil || user == nil || user.ID != 1 {
		t.Errorf("userFor(1) = %v, %v; want user 1", user, err)
	}
	if _, err := p.userFor(client.Context(), &Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: "99"}}); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("userFor(99) = %v, want ErrUserNotFound", err)
	}
}

func TestIssueRejectsUnusableTTL(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)

	for _, ttl := range []time.Duration{0, 500 * time.Millisecond} {
		if _, err := p.Issue(client.Context(), &testUser{ID: 1}, WithTTL(ttl)); err == nil {
			t.Errorf("Issue accepted WithTTL(%s), which Parse would reject", ttl)
		}
	}
}

func TestMissingSecretFailsIssueAndParse(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	token := issue(t, client.Context(), p, &testUser{ID: 1})
	keys, err := loadKeys(Config[testUser]{Algorithm: HS256})
	if err != nil {
		t.Fatal(err)
	}
	p.keys = keys

	if _, err := p.Issue(client.Context(), &testUser{ID: 1}); err == nil || !strings.Contains(err.Error(), "jwt:secret") {
		t.Errorf("Issue error = %v, want one naming jwt:secret", err)
	}
	if _, err := p.Parse(client.Context(), token.AccessToken); err == nil || !strings.Contains(err.Error(), "jwt:secret") {
		t.Errorf("Parse error = %v, want one naming jwt:secret", err)
	}
}

func TestIssueRejectsCaseVariantsOfRegisteredClaims(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)

	if _, err := p.Issue(client.Context(), &testUser{ID: 1}, WithClaims(map[string]any{"SUB": 7})); err == nil {
		t.Error("Issue accepted SUB, which parsing would decode into sub")
	}
	if _, err := p.Issue(client.Context(), &testUser{ID: 1}, WithClaims(map[string]any{"ſub": 7})); err == nil {
		t.Error("Issue accepted ſub, which parsing would decode into sub")
	}
}
