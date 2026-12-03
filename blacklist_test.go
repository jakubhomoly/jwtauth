package jwtauth

import (
	"errors"
	"testing"
	"time"

	"go.laravel.com/cache"
)

const twoWeeks = 20160 * time.Minute

func TestRefreshExpiredTokenInsideWindow(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.PersistentClaims = []string{"tenant", "absent"} })
	issuedAt := client.Now()
	old := issue(t, client.Context(), p, &testUser{ID: 1}, WithClaims(map[string]any{"tenant": "acme", "scratch": "x"}))

	client.Travel(3 * time.Hour)
	fresh, err := p.Refresh(client.Context(), old.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := p.Parse(client.Context(), fresh.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	oldClaims := unverified(t, old.AccessToken)
	if claims.Subject != "1" || claims.Prv != p.prv || claims.Issuer != testIssuer {
		t.Errorf("sub, prv, iss = %q, %q, %q", claims.Subject, claims.Prv, claims.Issuer)
	}
	if !claims.IssuedAt.Equal(issuedAt) {
		t.Errorf("iat = %v, want the original %v", claims.IssuedAt, issuedAt)
	}
	if now := client.Now(); !claims.NotBefore.Equal(now) || !claims.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("nbf, exp = %v, %v; want now and an hour later", claims.NotBefore, claims.ExpiresAt)
	}
	if claims.ID == oldClaims.ID {
		t.Error("the refreshed token kept the old jti")
	}
	if tenant, _ := claims.Get("tenant"); tenant != "acme" {
		t.Errorf("tenant = %v, want the persistent claim carried over", tenant)
	}
	if _, ok := claims.Get("scratch"); ok {
		t.Error("a claim that isn't persistent was carried over")
	}
	if _, ok := claims.Get("absent"); ok {
		t.Error("a persistent claim the old token lacked was added")
	}
	if fresh.ExpiresIn != 3600 || fresh.TokenType != "bearer" {
		t.Errorf("token = %+v", fresh)
	}
}

func TestRefreshAfterWindow(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	token := issue(t, client.Context(), p, &testUser{ID: 1})

	client.Travel(twoWeeks - time.Second)
	refreshed, err := p.Refresh(client.Context(), token.AccessToken)
	if err != nil {
		t.Fatalf("Refresh a second before the window ends: %v", err)
	}

	client.Travel(time.Second)
	if _, err := p.Refresh(client.Context(), refreshed.AccessToken); !errors.Is(err, ErrRefreshExpired) {
		t.Errorf("Refresh of an unexpired token past the original window = %v, want ErrRefreshExpired", err)
	}
	if _, err := p.Refresh(client.Context(), issue(t, client.Context(), p, &testUser{ID: 1}).AccessToken); err != nil {
		t.Errorf("Refresh of a new token: %v", err)
	}
}

func TestRefreshRejectsInvalidToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	other, _ := newTestPackage(t, func(cfg *Config[testUser]) { cfg.Issuer = "https://other.test" })
	token := issue(t, client.Context(), other, &testUser{ID: 1})

	client.Travel(3 * time.Hour)
	if _, err := p.Refresh(client.Context(), token.AccessToken); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("Refresh of an expired token from another issuer = %v, want ErrTokenInvalid", err)
	}
}

func TestRefreshBlacklistsOldToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	old := issue(t, client.Context(), p, &testUser{ID: 1})

	fresh, err := p.Refresh(client.Context(), old.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := p.Parse(client.Context(), old.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse of the old token = %v, want ErrTokenBlacklisted", err)
	}
	if _, err := p.Refresh(client.Context(), old.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("second Refresh of the old token = %v, want ErrTokenBlacklisted", err)
	}
	if _, err := p.Parse(client.Context(), fresh.AccessToken); err != nil {
		t.Errorf("Parse of the new token: %v", err)
	}
}

func TestBlacklistGracePeriod(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.BlacklistGracePeriod = 30 * time.Second })
	old := issue(t, client.Context(), p, &testUser{ID: 1})

	if _, err := p.Refresh(client.Context(), old.AccessToken); err != nil {
		t.Fatal(err)
	}
	client.Travel(20 * time.Second)
	if _, err := p.Parse(client.Context(), old.AccessToken); err != nil {
		t.Fatalf("Parse inside the grace period: %v", err)
	}
	// A parallel request refreshing the same token must not extend its grace.
	if _, err := p.Refresh(client.Context(), old.AccessToken); err != nil {
		t.Fatalf("second Refresh inside the grace period: %v", err)
	}

	client.Travel(9 * time.Second)
	if _, err := p.Parse(client.Context(), old.AccessToken); err != nil {
		t.Fatalf("Parse a second before the grace period ends: %v", err)
	}
	client.Travel(time.Second)
	if _, err := p.Parse(client.Context(), old.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse once the grace period ends = %v, want ErrTokenBlacklisted", err)
	}
}

func TestInvalidate(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	token := issue(t, client.Context(), p, &testUser{ID: 1})

	if err := p.Invalidate(client.Context(), token.AccessToken, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Parse(client.Context(), token.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse = %v, want ErrTokenBlacklisted", err)
	}
	if err := p.Invalidate(client.Context(), token.AccessToken, false); err != nil {
		t.Errorf("second Invalidate: %v", err)
	}
	if err := p.Invalidate(client.Context(), "", false); !errors.Is(err, ErrTokenAbsent) {
		t.Errorf("Invalidate(\"\") = %v, want ErrTokenAbsent", err)
	}
}

func TestInvalidateForeverIgnoresGracePeriod(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.BlacklistGracePeriod = time.Minute })
	ctx := client.Context()

	logout := issue(t, ctx, p, &testUser{ID: 1})
	if err := p.Invalidate(ctx, logout.AccessToken, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Parse(ctx, logout.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse after Invalidate forever = %v, want ErrTokenBlacklisted", err)
	}

	refreshed := issue(t, ctx, p, &testUser{ID: 1})
	if _, err := p.Refresh(ctx, refreshed.AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := p.Invalidate(ctx, refreshed.AccessToken, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Parse(ctx, refreshed.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse of a refreshed token invalidated forever during its grace = %v, want ErrTokenBlacklisted", err)
	}
}

func TestInvalidateExpiredTokenInsideWindow(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	token := issue(t, client.Context(), p, &testUser{ID: 1})

	client.Travel(3 * time.Hour)
	if err := p.Invalidate(client.Context(), token.AccessToken, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Refresh(client.Context(), token.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Refresh after Invalidate = %v, want ErrTokenBlacklisted", err)
	}

	client.Travel(twoWeeks)
	if err := p.Invalidate(client.Context(), signed(t, p, validClaims(p, client.Now().Add(-twoWeeks-time.Second))), false); !errors.Is(err, ErrRefreshExpired) {
		t.Errorf("Invalidate past the window = %v, want ErrRefreshExpired", err)
	}
}

func TestBlacklistDisabled(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) { cfg.BlacklistEnabled = false })
	ctx := client.Context()
	token := issue(t, ctx, p, &testUser{ID: 1})

	if err := p.Invalidate(ctx, token.AccessToken, true); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if _, err := p.Refresh(ctx, token.AccessToken); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := p.Parse(ctx, token.AccessToken); err != nil {
		t.Errorf("Parse after Invalidate and Refresh: %v", err)
	}
	if has, err := cache.Has(ctx, blacklistPrefix+unverified(t, token.AccessToken).ID); err != nil || has {
		t.Errorf("cache.Has = %v, %v; want no entry", has, err)
	}
}

func TestBlacklistEntryExpiresWithTheToken(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	ctx := client.Context()
	token := issue(t, ctx, p, &testUser{ID: 1})
	key := blacklistPrefix + unverified(t, token.AccessToken).ID

	if err := p.Invalidate(ctx, token.AccessToken, false); err != nil {
		t.Fatal(err)
	}
	client.Travel(twoWeeks + time.Minute - time.Second)
	if has, err := cache.Has(ctx, key); err != nil || !has {
		t.Fatalf("cache.Has before the refresh window plus a minute = %v, %v; want true", has, err)
	}
	client.Travel(2 * time.Second)
	if has, err := cache.Has(ctx, key); err != nil || has {
		t.Errorf("cache.Has after the refresh window plus a minute = %v, %v; want false", has, err)
	}
}

func TestBlacklistEntryForTokenWithoutExpiryOutlivesWindow(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, func(cfg *Config[testUser]) {
		cfg.TTL = 0
		cfg.RequiredClaims = []string{"iss", "iat", "nbf", "sub", "jti"}
	})
	ctx := client.Context()
	token := issue(t, ctx, p, &testUser{ID: 1})

	if err := p.Invalidate(ctx, token.AccessToken, true); err != nil {
		t.Fatal(err)
	}
	client.Travel(5 * 365 * 24 * time.Hour)
	if _, err := p.Parse(ctx, token.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Parse five years later = %v, want ErrTokenBlacklisted", err)
	}
}

func TestRefreshLosingTheRaceWithoutGraceFails(t *testing.T) {
	t.Parallel()
	p, client := newTestPackage(t, nil)
	old := issue(t, client.Context(), p, &testUser{ID: 1})

	// A parallel refresh wrote its entry after this one's blacklist read; an
	// entry that takes effect later stands in for that, since it doesn't make
	// the token blacklisted yet.
	jti := unverified(t, old.AccessToken).ID
	if err := cache.Put(client.Context(), blacklistPrefix+jti, "9999999999", time.Hour); err != nil {
		t.Fatal(err)
	}

	if _, err := p.Refresh(client.Context(), old.AccessToken); !errors.Is(err, ErrTokenBlacklisted) {
		t.Errorf("Refresh error = %v, want ErrTokenBlacklisted", err)
	}
}
