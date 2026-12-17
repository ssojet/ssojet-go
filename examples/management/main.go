// Command management lists the users and tenants of an SSOJet environment
// with the Management API.
//
//	export SSOJET_MANAGEMENT_CLIENT_ID=... SSOJET_MANAGEMENT_CLIENT_SECRET=...
//	go run ./examples/management
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/ssojet/ssojet-go/management"
)

func main() {
	client, err := management.New(management.Config{
		ClientID:     os.Getenv("SSOJET_MANAGEMENT_CLIENT_ID"),
		ClientSecret: os.Getenv("SSOJET_MANAGEMENT_CLIENT_SECRET"),
		Scope:        "read",
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Every user, page after page.
	users := client.Users.All(ctx, &management.ListUsersParams{ListParams: management.ListParams{Limit: 100}})
	for users.Next() {
		u := users.Current()
		fmt.Printf("user   %s  %s\n", u.ID, u.Email)
	}
	if err := users.Err(); err != nil {
		var apiErr *management.APIError
		if errors.As(err, &apiErr) {
			log.Fatalf("API error %d %s: %s", apiErr.StatusCode, apiErr.Code, apiErr.Description)
		}
		log.Fatal(err)
	}

	// One page of tenants.
	page, err := client.Tenants.List(ctx, &management.ListTenantsParams{ListParams: management.ListParams{Limit: 10}})
	if err != nil {
		log.Fatal(err)
	}
	for _, t := range page.Data {
		fmt.Printf("tenant %s  %s  %v\n", t.ID, t.Name, t.Domains)
	}
	if page.HasMore() {
		fmt.Println("more tenants: pass NextCursor as Cursor")
	}
}
