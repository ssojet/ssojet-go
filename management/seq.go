package management

import "iter"

// Seq returns the iterator as a range-over-func sequence (Go 1.23+):
//
//	for user, err := range client.Users.All(ctx, nil).Seq() {
//		if err != nil { ... }
//	}
//
// An error is yielded once, as the last element.
func (it *Iterator[T]) Seq() iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for it.Next() {
			if !yield(it.Current(), nil) {
				return
			}
		}
		if err := it.Err(); err != nil {
			var zero T
			yield(zero, err)
		}
	}
}
