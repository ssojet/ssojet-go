package ssojet

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// DefaultJWKSCacheTTL bounds how long fetched signing keys are trusted
// without a refetch.
const DefaultJWKSCacheTTL = time.Hour

// expiringKeySet is a remote key set that is dropped and refetched once it
// is older than ttl. go-oidc's RemoteKeySet refetches when a token names an
// unknown key (rotation) but otherwise keeps every key it has seen for the
// life of the process: without the expiry, a key the provider withdrew
// would stay trusted.
type expiringKeySet struct {
	url    string
	client *http.Client
	ttl    time.Duration
	now    func() time.Time

	mu      sync.Mutex
	current *oidc.RemoteKeySet
	created time.Time
}

func newExpiringKeySet(url string, client *http.Client, ttl time.Duration) *expiringKeySet {
	return &expiringKeySet{url: url, client: client, ttl: ttl, now: time.Now}
}

func (k *expiringKeySet) keySet() *oidc.RemoteKeySet {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.current == nil || k.now().Sub(k.created) >= k.ttl {
		// The key set fetches with its own long-lived context: it outlives
		// the request that first needs it.
		k.current = oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), k.client), k.url)
		k.created = k.now()
	}
	return k.current
}

func (k *expiringKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	return k.keySet().VerifySignature(ctx, jwt)
}
