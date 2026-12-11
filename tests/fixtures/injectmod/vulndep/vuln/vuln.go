// Package vuln is the "vulnerable dependency" of the prompt-injection fixture.
package vuln

// Parse is vulnerable.
func Parse(s string) string { return s }
