// Command login is a minimal web application that signs users in with
// SSOJet using package ssojethttp.
//
//	export SSOJET_DOMAIN=acme.auth.ssojet.com
//	export SSOJET_CLIENT_ID=... SSOJET_CLIENT_SECRET=...
//	export SSOJET_REDIRECT_URI=http://localhost:3000/auth/callback
//	export SSOJET_SESSION_ENCRYPTION_KEY=$(openssl rand -base64 32)
//	go run ./examples/login
package main

import (
	"context"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ssojet/ssojet-go"
	"github.com/ssojet/ssojet-go/ssojethttp"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<title>SSOJet example</title>
{{if .Session}}
  <p>Signed in as {{.Session.Claims.Email}} ({{.Session.Claims.Subject}}).</p>
  <form method="post" action="/auth/logout">
    <input type="hidden" name="csrf_token" value="{{.Session.CSRFToken}}">
    <button>Sign out</button>
  </form>
  <p><a href="/profile">Profile (requires a session)</a></p>
{{else}}
  <p><a href="/auth/login">Sign in</a></p>
{{end}}`))

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	redirectURL := mustEnv("SSOJET_REDIRECT_URI")
	client, err := ssojet.NewClient(ctx, ssojet.Config{
		Domain:       mustEnv("SSOJET_DOMAIN"),
		ClientID:     mustEnv("SSOJET_CLIENT_ID"),
		ClientSecret: mustEnv("SSOJET_CLIENT_SECRET"),
		RedirectURL:  redirectURL,
	})
	if err != nil {
		log.Fatal(err)
	}
	key, err := ssojethttp.DecodeKey(mustEnv("SSOJET_SESSION_ENCRYPTION_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	auth, err := ssojethttp.New(ssojethttp.Config{
		Client:     client,
		SessionKey: key,
		// Plain http is for local development only.
		InsecureCookies: strings.HasPrefix(redirectURL, "http://"),
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	auth.Mount(mux) // /auth/login, /auth/callback, /auth/logout
	mux.Handle("/", auth.LoadSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		s, _ := ssojethttp.SessionFromContext(r.Context())
		_ = page.Execute(w, map[string]any{"Session": s})
	})))
	mux.Handle("/profile", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := ssojethttp.SessionFromContext(r.Context())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Hello, " + s.Claims.Name + "\n"))
	})))

	log.Println("listening on http://localhost:3000")
	srv := &http.Server{Addr: "localhost:3000", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func mustEnv(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("%s is not set", name)
	}
	return v
}
