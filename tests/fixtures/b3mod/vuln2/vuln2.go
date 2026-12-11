// Package vuln2 is ALSO a target package. Its call to vuln.Parse must still count
// (only calls inside a target's OWN package are skipped). Regression test for a Phase 2 bug.
package vuln2

import "example.com/b3mod/vuln"

// Thing is a target that nobody calls.
func Thing() string { return vuln.Parse("c") }
