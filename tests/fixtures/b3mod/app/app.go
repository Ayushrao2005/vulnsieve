package app

import (
	"io"

	v "example.com/b3mod/vuln"
)

type wrapper struct{ v.Reader } // promoted methods

func Direct() string { return v.Parse("a") } // hit: vuln.Parse

func Generic() int { return v.Map[int](1) } // hit: vuln.Map

func Pointer() { r := &v.Reader{}; r.Read(nil) } // hit: Reader.Read

func Promoted() string { var w wrapper; return w.Name() } // hit: Reader.Name

func ViaInterface(r io.Reader) { r.Read(nil) } // NOT resolved: interface call

func ViaFuncValue() { f := v.Parse; f("x") } // NOT resolved: function value

func NotATarget() { r := &v.Reader{}; r.Close(); v.Safe() } // not targets

// v.Unused() in a comment does not count
var s = "v.Unused()"
