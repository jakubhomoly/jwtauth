package jwtauth

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
)

const (
	blacklistPrefix = "jwtauth:blacklist:"
	// blacklistForever marks an entry that took effect at once and never
	// lapses while the token could still be used.
	blacklistForever = "forever"
	// neverExpiresTTL keeps entries for tokens without exp, because Laravel
	// Go requires a lifetime on every cached value.
	neverExpiresTTL = 10 * 365 * 24 * time.Hour
)

// blacklist records that claims' token stops working: after the grace period,
// or at once when forever is set.
//
// Entries are strings, either unix seconds or blacklistForever, because every
// cache store round-trips them through JSON and one Go type then decodes both.
// It reports whether this call wrote the entry, rather than finding one that
// an earlier call wrote.
func (p *Package[T]) blacklist(ctx context.Context, claims *Claims, forever bool) (bool, error) {
	if claims.ID == "" {
		return false, invalid(fmt.Errorf("the token has no jti claim to blacklist it by"))
	}
	now := date.Now(ctx)
	key, ttl := blacklistPrefix+claims.ID, p.blacklistTTL(claims, now)

	if forever {
		// Put rather than Add: a forever entry can only take effect sooner
		// than a grace-period entry that a refresh already wrote.
		return true, cache.Put(ctx, key, blacklistForever, ttl)
	}
	// Add keeps the first entry when parallel requests refresh the same
	// token, so a later one can't push the grace period back.
	return cache.Add(ctx, key, strconv.FormatInt(now.Add(p.cfg.BlacklistGracePeriod).Unix(), 10), ttl)
}

// blacklisted reports whether claims' token has a blacklist entry that has
// taken effect.
func (p *Package[T]) blacklisted(ctx context.Context, claims *Claims, now time.Time) (bool, error) {
	if claims.ID == "" {
		return false, nil
	}
	entry, ok, err := cache.Get[string](ctx, blacklistPrefix+claims.ID)
	if err != nil || !ok {
		return false, err
	}
	if entry == blacklistForever {
		return true, nil
	}
	from, err := strconv.ParseInt(entry, 10, 64)
	if err != nil {
		return false, fmt.Errorf("jwtauth: the blacklist entry for jti %s is corrupt: %w", claims.ID, err)
	}

	return !now.Before(time.Unix(from, 0)), nil
}

// blacklistTTL is how long the entry must outlive now: until the token can no
// longer be parsed (exp plus leeway) or refreshed (iat plus RefreshTTL).
func (p *Package[T]) blacklistTTL(claims *Claims, now time.Time) time.Duration {
	if claims.ExpiresAt == nil {
		return neverExpiresTTL
	}
	dead := claims.ExpiresAt.Add(p.cfg.Leeway)
	if claims.IssuedAt != nil {
		if refreshEnd := claims.IssuedAt.Add(p.cfg.RefreshTTL); refreshEnd.After(dead) {
			dead = refreshEnd
		}
	}

	return max(dead.Sub(now), 0) + time.Minute
}
