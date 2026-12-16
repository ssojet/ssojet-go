package management

import (
	"context"
	"errors"
	"net/url"
	"strconv"
)

// ListParams pages through a list. Limit 0 uses the API's default; Cursor is
// the NextCursor of the previous page.
type ListParams struct {
	Limit  int
	Cursor string
}

func (p *ListParams) values() url.Values {
	q := url.Values{}
	if p == nil {
		return q
	}
	if p.Limit > 0 {
		q.Set("limit", strconv.Itoa(p.Limit))
	}
	if p.Cursor != "" {
		q.Set("cursor", p.Cursor)
	}
	return q
}

// Page is one page of a list.
type Page[T any] struct {
	Data []T
	// NextCursor fetches the next page; empty on the last page.
	NextCursor string
}

// HasMore reports whether another page follows.
func (p *Page[T]) HasMore() bool { return p.NextCursor != "" }

// errCursorLoop stops an iterator when the API returns a cursor it already
// returned, which would otherwise loop forever.
var errCursorLoop = errors.New("management: the API returned the same cursor twice")

// Iterator walks every item of a list, fetching pages as needed:
//
//	it := client.Users.All(ctx, nil)
//	for it.Next() {
//		user := it.Current()
//	}
//	if err := it.Err(); err != nil { ... }
type Iterator[T any] struct {
	ctx    context.Context
	fetch  func(ctx context.Context, cursor string) (*Page[T], error)
	cursor string
	seen   map[string]bool
	page   []T
	idx    int
	cur    T
	done   bool
	err    error
}

func newIterator[T any](ctx context.Context, start string, fetch func(context.Context, string) (*Page[T], error)) *Iterator[T] {
	return &Iterator[T]{ctx: ctx, fetch: fetch, cursor: start, seen: map[string]bool{}}
}

// Next advances to the next item and reports whether there is one.
func (it *Iterator[T]) Next() bool {
	for {
		if it.idx < len(it.page) {
			it.cur = it.page[it.idx]
			it.idx++
			return true
		}
		if it.done || it.err != nil {
			return false
		}
		page, err := it.fetch(it.ctx, it.cursor)
		if err != nil {
			it.err = err
			return false
		}
		it.page, it.idx = page.Data, 0
		switch {
		case page.NextCursor == "":
			it.done = true
		case it.seen[page.NextCursor]:
			it.err = errCursorLoop
			it.done = true
		default:
			it.seen[page.NextCursor] = true
			it.cursor = page.NextCursor
		}
	}
}

// Current is the item Next moved to.
func (it *Iterator[T]) Current() T { return it.cur }

// Err is the error that stopped the iteration, if any.
func (it *Iterator[T]) Err() error { return it.err }
