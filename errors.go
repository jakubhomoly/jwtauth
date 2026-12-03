package jwtauth

import "net/http"

// tokenError is an authentication failure that renders as 401.
type tokenError string

func (e tokenError) Error() string   { return string(e) }
func (tokenError) StatusCode() int { return http.StatusUnauthorized }

// The errors the guard and the token functions return. Each renders as
// 401 Unauthorized. Compare with errors.Is; parse failures wrap their cause.
var (
	ErrTokenAbsent      error = tokenError("Token not provided.")
	ErrTokenInvalid     error = tokenError("Token is invalid.")
	ErrTokenExpired     error = tokenError("Token has expired.")
	ErrTokenBlacklisted error = tokenError("Token has been blacklisted.")
	ErrRefreshExpired   error = tokenError("Token can no longer be refreshed.")
	ErrSubjectMismatch  error = tokenError("Token was issued for another user type.")
	ErrUserNotFound     error = tokenError("User not found.")
)
