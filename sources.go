package jwtauth

import "go.laravel.com/web"

// Source finds a token in a request. It returns "" when the request has none.
type Source interface {
	Token(r *web.Request) string
}

// Header reads the token from a header, after a prefix such as "Bearer"
// (matched case-insensitively). The zero value reads Authorization: Bearer.
type Header struct {
	Name   string
	Prefix string
}

func (h Header) Token(r *web.Request) string { return "" }

// Query reads the token from a query-string parameter. The zero value reads
// ?token=.
type Query struct {
	Key string
}

func (q Query) Token(r *web.Request) string { return "" }

// Cookie reads the token from a cookie. The zero value reads the token
// cookie. On web routes, Laravel decrypts cookies before this reads them.
type Cookie struct {
	Name string
}

func (c Cookie) Token(r *web.Request) string { return "" }

// Input reads the token from a field of the request body (JSON or form).
// The zero value reads the token field.
type Input struct {
	Key string
}

func (i Input) Token(r *web.Request) string { return "" }

// RouteParam reads the token from a route parameter. The zero value reads
// {token}.
type RouteParam struct {
	Name string
}

func (p RouteParam) Token(r *web.Request) string { return "" }

// tokenFrom returns the first token any of sources finds, or "".
func tokenFrom(r *web.Request, sources []Source) string {
	for _, source := range sources {
		if token := source.Token(r); token != "" {
			return token
		}
	}

	return ""
}
