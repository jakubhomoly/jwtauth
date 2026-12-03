package jwtauth

import "context"

// userFor finds the user that claims' sub names.
func (p *Package[T]) userFor(ctx context.Context, claims *Claims) (*T, error) {
	user, err := p.cfg.Users.Find(ctx, claims.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	return user, nil
}
