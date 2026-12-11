// Package lib is dependency code: one function the app uses, one it never reaches.
package lib

import "example.com/vulndep/vuln"

// Use is called by the app.
func Use(s string) string { return vuln.Parse(s) }

func neverCalled() { vuln.Unreached() }

var _ = neverCalled
