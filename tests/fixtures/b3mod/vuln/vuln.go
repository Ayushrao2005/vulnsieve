// Package vuln plays the "vulnerable package" in B3 tests.
package vuln

// Parse is a vulnerable function (target).
func Parse(s string) string { return s }

// Safe is not a target.
func Safe() {}

// Map is a vulnerable generic function (target).
func Map[T any](x T) T { return x }

// Reader has a vulnerable pointer method Read and a vulnerable value method Name.
type Reader struct{}

func (r *Reader) Read(p []byte) (int, error) { return 0, nil }
func (r Reader) Name() string                 { return "r" }

// Close is NOT a target.
func (r *Reader) Close() error { return nil }

// Unused is a target that nobody calls.
func Unused() {}

// internal call inside the vulnerable package itself must be skipped
func helper() { Parse("x") }
