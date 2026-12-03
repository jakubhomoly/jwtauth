package jwtauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"
)

func newRequest(t *testing.T, method, target, body string, headers map[string]string) *web.Request {
	t.Helper()

	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	return web.NewRequest(req)
}

func TestHeaderSource(t *testing.T) {
	tests := []struct {
		name   string
		source Header
		header string
		value  string
		want   string
	}{
		{"zero value reads bearer", Header{}, "Authorization", "Bearer abc", "abc"},
		{"scheme is case-insensitive", Header{}, "Authorization", "bEaReR abc", "abc"},
		{"extra spaces are trimmed", Header{}, "Authorization", "  Bearer    abc  ", "abc"},
		{"tab separates scheme and token", Header{}, "Authorization", "Bearer\tabc", "abc"},
		{"wrong scheme", Header{}, "Authorization", "Basic abc", ""},
		{"scheme glued to token", Header{}, "Authorization", "Bearerabc", ""},
		{"scheme with no token", Header{}, "Authorization", "Bearer", ""},
		{"scheme with blank token", Header{}, "Authorization", "Bearer   ", ""},
		{"absent header", Header{}, "Authorization", "", ""},
		{"custom prefix", Header{Prefix: "Token"}, "Authorization", "token abc", "abc"},
		{"custom prefix rejects bearer", Header{Prefix: "Token"}, "Authorization", "Bearer abc", ""},
		{"custom name defaults to whole value", Header{Name: "X-Api-Token"}, "x-api-token", "  abc ", "abc"},
		{"custom name and prefix", Header{Name: "X-Auth", Prefix: "jwt"}, "X-Auth", "JWT abc", "abc"},
		{"custom name ignores authorization", Header{Name: "X-Auth", Prefix: "jwt"}, "Authorization", "jwt abc", ""},
		{"prefix without name reads authorization", Header{Prefix: "jwt"}, "Authorization", "jwt abc", "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := map[string]string{}
			if tt.value != "" {
				headers[tt.header] = tt.value
			}
			r := newRequest(t, http.MethodGet, "/", "", headers)

			if got := tt.source.Token(r); got != tt.want {
				t.Errorf("Token() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestQuerySource(t *testing.T) {
	tests := []struct {
		name   string
		source Query
		target string
		body   string
		want   string
	}{
		{"zero value reads token", Query{}, "/?token=abc", "", "abc"},
		{"custom key", Query{Key: "jwt"}, "/?jwt=abc&token=other", "", "abc"},
		{"custom key ignores token", Query{Key: "jwt"}, "/?token=abc", "", ""},
		{"absent", Query{}, "/", "", ""},
		{"empty value", Query{}, "/?token=", "", ""},
		{"url-decoded", Query{}, "/?token=a%2Bb", "", "a+b"},
		{"ignores form body", Query{}, "/", "token=abc", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := map[string]string{}
			if tt.body != "" {
				headers["Content-Type"] = "application/x-www-form-urlencoded"
			}
			r := newRequest(t, http.MethodPost, tt.target, tt.body, headers)

			if got := tt.source.Token(r); got != tt.want {
				t.Errorf("Token() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCookieSource(t *testing.T) {
	tests := []struct {
		name   string
		source Cookie
		cookie *http.Cookie
		want   string
	}{
		{"zero value reads token", Cookie{}, &http.Cookie{Name: "token", Value: "abc"}, "abc"},
		{"custom name", Cookie{Name: "jwt"}, &http.Cookie{Name: "jwt", Value: "abc"}, "abc"},
		{"custom name ignores token", Cookie{Name: "jwt"}, &http.Cookie{Name: "token", Value: "abc"}, ""},
		{"absent", Cookie{}, nil, ""},
		{"empty value", Cookie{}, &http.Cookie{Name: "token", Value: ""}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.cookie != nil {
				req.AddCookie(tt.cookie)
			}

			if got := tt.source.Token(web.NewRequest(req)); got != tt.want {
				t.Errorf("Token() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInputSource(t *testing.T) {
	const (
		jsonType = "application/json"
		formType = "application/x-www-form-urlencoded"
	)
	tests := []struct {
		name        string
		source      Input
		contentType string
		body        string
		want        string
	}{
		{"json zero value", Input{}, jsonType, `{"token":"abc"}`, "abc"},
		{"json custom key", Input{Key: "jwt"}, jsonType, `{"jwt":"abc","token":"other"}`, "abc"},
		{"json custom key ignores token", Input{Key: "jwt"}, jsonType, `{"token":"abc"}`, ""},
		{"json absent", Input{}, jsonType, `{"other":"abc"}`, ""},
		{"json empty value", Input{}, jsonType, `{"token":""}`, ""},
		{"json non-string value", Input{}, jsonType, `{"token":123}`, ""},
		{"json malformed", Input{}, jsonType, `{"token":`, ""},
		{"form zero value", Input{}, formType, "token=abc", "abc"},
		{"form custom key", Input{Key: "jwt"}, formType, "jwt=abc&token=other", "abc"},
		{"form empty value", Input{}, formType, "token=", ""},
		{"no body", Input{}, "", "", ""},
		{"unsupported content type", Input{}, "text/plain", "token=abc", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := map[string]string{}
			if tt.contentType != "" {
				headers["Content-Type"] = tt.contentType
			}
			r := newRequest(t, http.MethodPost, "/", tt.body, headers)

			if got := tt.source.Token(r); got != tt.want {
				t.Errorf("Token() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInputSourceLeavesBodyForHandler(t *testing.T) {
	const body = `{"token":"abc","name":"Ada"}`
	r := newRequest(t, http.MethodPost, "/", body, map[string]string{"Content-Type": "application/json"})

	if got := (Input{}).Token(r); got != "abc" {
		t.Fatalf("Token() = %q, want %q", got, "abc")
	}

	var payload struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	if err := r.BindInto(&payload); err != nil {
		t.Fatalf("BindInto after Token: %v", err)
	}
	if payload.Token != "abc" || payload.Name != "Ada" {
		t.Errorf("BindInto after Token = %+v", payload)
	}

	if err := r.JSONInto(&payload); err != nil {
		t.Fatalf("JSONInto after Token: %v", err)
	}
	if payload.Name != "Ada" {
		t.Errorf("JSONInto after Token = %+v", payload)
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != body {
		t.Errorf("body after Token = %q, want %q", raw, body)
	}
}

func TestRouteParamSource(t *testing.T) {
	tests := []struct {
		name   string
		source RouteParam
		params map[string]string
		want   string
	}{
		{"zero value reads token", RouteParam{}, map[string]string{"token": "abc"}, "abc"},
		{"custom name", RouteParam{Name: "jwt"}, map[string]string{"jwt": "abc", "token": "other"}, "abc"},
		{"custom name ignores token", RouteParam{Name: "jwt"}, map[string]string{"token": "abc"}, ""},
		{"absent", RouteParam{}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for name, value := range tt.params {
				req.SetPathValue(name, value)
			}

			if got := tt.source.Token(web.NewRequest(req)); got != tt.want {
				t.Errorf("Token() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTokenFromFirstHitWins(t *testing.T) {
	r := newRequest(t, http.MethodGet, "/?token=from-query", "", map[string]string{"Authorization": "Bearer from-header"})

	tests := []struct {
		name    string
		sources []Source
		want    string
	}{
		{"header first", []Source{Header{}, Query{}}, "from-header"},
		{"query first", []Source{Query{}, Header{}}, "from-query"},
		{"skips sources with no token", []Source{Cookie{}, Input{}, RouteParam{}, Query{}, Header{}}, "from-query"},
		{"custom source", []Source{sourceFunc(func(*web.Request) string { return "custom" }), Header{}}, "custom"},
		{"no sources", nil, ""},
		{"no hit", []Source{Cookie{}, RouteParam{}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tokenFrom(r, tt.sources); got != tt.want {
				t.Errorf("tokenFrom() = %q, want %q", got, tt.want)
			}
		})
	}
}

type sourceFunc func(*web.Request) string

func (f sourceFunc) Token(r *web.Request) string { return f(r) }
