package management_test

import (
	"context"
	"fmt"
	"log"

	"github.com/ssojet/ssojet-go/management"
)

func ExampleUsersService_All() {
	client, err := management.New(management.Config{ClientID: "client-id", ClientSecret: "client-secret"})
	if err != nil {
		log.Fatal(err)
	}
	it := client.Users.All(context.Background(), nil)
	for it.Next() {
		fmt.Println(it.Current().Email)
	}
	if err := it.Err(); err != nil {
		log.Println(err)
	}
}
