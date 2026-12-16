package management

import (
	"context"
	"net/http"
)

// Webhook is a webhook endpoint subscribed to events.
type Webhook struct {
	ID     string   `json:"id"`
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Status string   `json:"status"`
	// IsActive reports whether deliveries are sent.
	IsActive bool `json:"is_active"`
	// Secret signs deliveries (see package webhook). Keep it secret.
	Secret    string `json:"secret,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// CreateWebhookParams describe a new webhook endpoint.
type CreateWebhookParams struct {
	URL    string
	Events []string
	// Disabled creates the endpoint without sending deliveries yet.
	Disabled bool
	// Secret sets the signing secret; empty lets SSOJet generate one.
	Secret string
}

// UpdateWebhookParams replace a webhook's settings. URL and Events are
// required by the API.
type UpdateWebhookParams struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
	// Status, e.g. "active" or "inactive"; empty leaves it unchanged.
	Status string `json:"status,omitempty"`
	// Secret replaces the signing secret when not empty.
	Secret string `json:"secret_key,omitempty"`
}

// WebhookTestResult reports one test delivery.
type WebhookTestResult struct {
	// Success is true when the endpoint answered 2xx.
	Success      bool   `json:"success"`
	Event        string `json:"event"`
	EventID      string `json:"event_id"`
	StatusCode   int    `json:"status_code"`
	Status       string `json:"status"`
	ResponseBody string `json:"response_body"`
	DurationMs   int64  `json:"duration_ms"`
	// Error is set when no answer arrived at all.
	Error string `json:"error,omitempty"`
}

// WebhooksService manages webhook endpoints.
type WebhooksService struct{ c *Client }

type webhookList struct {
	Webhooks   []Webhook `json:"webhooks"`
	NextCursor string    `json:"next_cursor"`
}

// List returns the environment's webhook endpoints.
func (s *WebhooksService) List(ctx context.Context) (*Page[Webhook], error) {
	var out webhookList
	if err := s.c.do(ctx, http.MethodGet, "/project/webhooks", nil, nil, &out); err != nil {
		return nil, err
	}
	return &Page[Webhook]{Data: out.Webhooks, NextCursor: out.NextCursor}, nil
}

// Create adds a webhook endpoint.
func (s *WebhooksService) Create(ctx context.Context, params CreateWebhookParams) (*Webhook, error) {
	body := map[string]any{"url": params.URL, "events": nonNil(params.Events), "is_active": !params.Disabled}
	if params.Secret != "" {
		body["secret_key"] = params.Secret
	}
	var out Webhook
	if err := s.c.do(ctx, http.MethodPost, "/project/webhooks", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Update replaces a webhook endpoint's settings.
func (s *WebhooksService) Update(ctx context.Context, webhookID string, params UpdateWebhookParams) (*Webhook, error) {
	if err := requireIDs(webhookID); err != nil {
		return nil, err
	}
	params.Events = nonNil(params.Events)
	var out Webhook
	if err := s.c.do(ctx, http.MethodPut, path("project", "webhooks", webhookID), nil, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete removes a webhook endpoint.
func (s *WebhooksService) Delete(ctx context.Context, webhookID string) error {
	if err := requireIDs(webhookID); err != nil {
		return err
	}
	return s.c.do(ctx, http.MethodDelete, path("project", "webhooks", webhookID), nil, nil, nil)
}

// Test sends one signed sample event to the endpoint and reports the
// outcome. event, e.g. "user.created", defaults to the endpoint's first
// subscribed event.
func (s *WebhooksService) Test(ctx context.Context, webhookID, event string) (*WebhookTestResult, error) {
	if err := requireIDs(webhookID); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if event != "" {
		body["event"] = event
	}
	var out WebhookTestResult
	if err := s.c.do(ctx, http.MethodPost, path("project", "webhooks", webhookID, "test"), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
