package management

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Event is an entry of the event log.
type Event struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	SessionID string         `json:"session_id,omitempty"`
	Summary   string         `json:"summary"`
	Data      map[string]any `json:"data"`
	Context   EventContext   `json:"context"`
	CreatedAt string         `json:"created_at"`
	UpdatedAt string         `json:"updated_at,omitempty"`
}

// EventContext is where an event came from.
type EventContext struct {
	ClientID  string `json:"client_id,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Country   string `json:"country,omitempty"`
	City      string `json:"city,omitempty"`
}

// ListEventsParams filter and page the event log.
type ListEventsParams struct {
	ListParams
	// Names keeps only these events, e.g. "user.created".
	Names     []string
	TenantID  string
	UserID    string
	Status    string
	Email     string
	SessionID string
	Search    string
	// From and To bound the creation time; zero means unbounded.
	From time.Time
	To   time.Time
}

func (p *ListEventsParams) values() url.Values {
	if p == nil {
		return url.Values{}
	}
	q := p.ListParams.values()
	for _, n := range p.Names {
		q.Add("event", n)
	}
	setIf(q, "tenant_id", p.TenantID)
	setIf(q, "user_id", p.UserID)
	setIf(q, "status", p.Status)
	setIf(q, "email", p.Email)
	setIf(q, "session_id", p.SessionID)
	setIf(q, "search", p.Search)
	if !p.From.IsZero() {
		q.Set("from", p.From.UTC().Format(time.RFC3339))
	}
	if !p.To.IsZero() {
		q.Set("to", p.To.UTC().Format(time.RFC3339))
	}
	return q
}

// EventsService reads the event log.
type EventsService struct{ c *Client }

type eventList struct {
	Events     []Event `json:"events"`
	NextCursor string  `json:"next_cursor"`
}

// List returns one page of events, newest first.
func (s *EventsService) List(ctx context.Context, params *ListEventsParams) (*Page[Event], error) {
	var out eventList
	if err := s.c.do(ctx, http.MethodGet, "/events", params.values(), nil, &out); err != nil {
		return nil, err
	}
	return &Page[Event]{Data: out.Events, NextCursor: out.NextCursor}, nil
}

// All iterates over every event matching params.
func (s *EventsService) All(ctx context.Context, params *ListEventsParams) *Iterator[Event] {
	p := ListEventsParams{}
	if params != nil {
		p = *params
	}
	return newIterator(ctx, p.Cursor, func(ctx context.Context, cursor string) (*Page[Event], error) {
		p.Cursor = cursor
		return s.List(ctx, &p)
	})
}

// Get returns an event.
func (s *EventsService) Get(ctx context.Context, eventID string) (*Event, error) {
	if err := requireIDs(eventID); err != nil {
		return nil, err
	}
	var out Event
	if err := s.c.do(ctx, http.MethodGet, path("events", eventID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
