package webhook_test

import (
	"fmt"
	"net/http"
	"time"

	"github.com/ssojet/ssojet-go/webhook"
)

func ExampleVerify() {
	body := []byte(`{"event":"user.created","event_id":"evt_01","data":{"test":true},"created_at":"2023-11-14T22:13:20Z"}`)
	header := http.Header{}
	header.Set("webhook-id", "evt_01")
	header.Set("webhook-timestamp", "1700000000")
	header.Set("webhook-signature", "v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I=")

	// In a real handler, omit WithNow: the timestamp is checked against now.
	event, err := webhook.Verify(body, header, "test_secret_123",
		webhook.WithNow(func() time.Time { return time.Unix(1700000000, 0) }))
	if err != nil {
		fmt.Println("rejected:", err)
		return
	}
	fmt.Println(event.Type, event.ID)
	// Output: user.created evt_01
}
