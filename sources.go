package jwtauth

import (
	"cmp"
	"strings"

	"go.laravel.com/web"
)

// Source finds a token in a request. It returns "" when the request has none.
type Source interface {
	Token(r *web.Request) string
}

// Header reads the token from a header, after a prefix such as "Bearer"
// (matched case-insensitively, and followed by whitespace). The zero value
// reads Authorization: Bearer. A Name with no Prefix treats the whole header
// value as the token, for headers like X-Api-Token.
type Header struct {
	Name   string
	Prefix string
}

func (h Header) Token(r *web.Request) string {
	name, prefix := h.Name, h.Prefix
	if name == "" {
		name, prefix = "Authorization", cmp.Or(prefix, "Bearer")
	}

	value := strings.TrimSpace(r.Header.Get(name))
	if prefix == "" {
		return value
	}

	// Requiring whitespace after the scheme keeps "Bearerabc" from yielding "abc".
	if len(value) <= len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return ""
	}
	if rest := value[len(prefix):]; rest[0] == ' ' || rest[0] == '\t' {
		return strings.TrimSpace(rest)
	}

	return ""
}

// Query reads the token from a query-string parameter. The zero value reads
// ?token=. It never looks at the body.
type Query struct {
	Key string
}

func (q Query) Token(r *web.Request) string {
	return r.URL.Query().Get(cmp.Or(q.Key, "token"))
}

// Cookie reads the token from a cookie. The zero value reads the token
// cookie. On web routes, Laravel decrypts cookies before this reads them.
type Cookie struct {
	Name string
}

func (c Cookie) Token(r *web.Request) string {
	cookie, err := r.Cookie(cmp.Or(c.Name, "token"))
	if err != nil {
		return ""
	}

	return cookie.Value
}

// Input reads the token from a field of the request body (JSON or form).
// The zero value reads the token field. Only a top-level string field
// counts, and a route that hands its body to a standard http.Handler has no
// parsed input to read. The body stays readable for the handler.
type Input struct {
	Key string
}

func (i Input) Token(r *web.Request) string {
	// BindInto reads the input the router already parsed, so the body is not
	// consumed a second time. A body that fails to parse is the handler's error
	// to report, so it is ignored here.
	var fields map[string]any
	if err := r.BindInto(&fields); err != nil {
		return ""
	}

	token, _ := fields[cmp.Or(i.Key, "token")].(string)

	return token
}

// RouteParam reads the token from a route parameter. The zero value reads
// {token}.
type RouteParam struct {
	Name string
}

func (p RouteParam) Token(r *web.Request) string {
	return r.PathValue(cmp.Or(p.Name, "token"))
}

// tokenFrom returns the first token any of sources finds, or "".
func tokenFrom(r *web.Request, sources []Source) string {
	for _, source := range sources {
		if token := source.Token(r); token != "" {
			return token
		}
	}

	return ""
}
