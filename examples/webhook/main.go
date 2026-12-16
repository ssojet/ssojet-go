// Command webhook receives SSOJet webhook deliveries and verifies their
// signatures.
//
//	export SSOJET_WEBHOOK_SECRET=...   # the endpoint's signing secret
//	go run ./examples/webhook
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ssojet/ssojet-go/webhook"
)

func main() {
	secret := os.Getenv("SSOJET_WEBHOOK_SECRET")
	if secret == "" {
		log.Fatal("SSOJET_WEBHOOK_SECRET is not set")
	}

	http.HandleFunc("/webhooks/ssojet", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Read the raw body: the signature covers these exact bytes.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		event, err := webhook.Verify(body, r.Header, secret)
		if err != nil {
			if errors.Is(err, webhook.ErrTimestampTooOld) {
				log.Printf("stale delivery refused")
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Deliveries can repeat: use event.ID to process each event once.
		switch event.Type {
		case "user.created":
			var data struct {
				User struct {
					ID    string `json:"id"`
					Email string `json:"email"`
				} `json:"user"`
			}
			if err := json.Unmarshal(event.Data, &data); err == nil {
				log.Printf("user created: %s", data.User.ID)
			}
		default:
			log.Printf("event %s (%s)", event.Type, event.ID)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Addr: "localhost:4000", ReadHeaderTimeout: 10 * time.Second}
	log.Println("listening on http://localhost:4000/webhooks/ssojet")
	log.Fatal(srv.ListenAndServe())
}
