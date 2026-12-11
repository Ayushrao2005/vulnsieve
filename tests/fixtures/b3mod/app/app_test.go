package app

import (
	"testing"

	v "example.com/b3mod/vuln"
)

func TestX(t *testing.T) { v.Unused() } // test files are excluded
