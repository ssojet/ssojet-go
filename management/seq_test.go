package management

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestSeq(t *testing.T) {
	f := newFakeAPI(t)
	f.handler = func(w http.ResponseWriter, r *http.Request, n int) {
		switch n {
		case 0:
			_, _ = w.Write([]byte(`{"users":[{"id":"1"},{"id":"2"}],"next_cursor":"c"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}
	c := f.client(t)
	var ids []string
	var gotErr error
	for u, err := range c.Users.All(context.Background(), nil).Seq() {
		if err != nil {
			gotErr = err
			break
		}
		ids = append(ids, u.ID)
	}
	var e *APIError
	if len(ids) != 2 || !errors.As(gotErr, &e) {
		t.Fatalf("ids=%v err=%v", ids, gotErr)
	}
	for range c.Users.All(context.Background(), nil).Seq() {
		break // early exit
	}
}
