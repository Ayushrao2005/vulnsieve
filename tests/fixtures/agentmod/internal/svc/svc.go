package svc

import (
	"net"

	"example.com/vulndep/lib"
	"example.com/vulndep/vuln"
)

// Serve accepts on any listener: an interface call.
func Serve(ln net.Listener) { ln.Accept() }

// Start converts the vulnerable concrete type into a net.Listener.
func Start() { Serve(&vuln.Listener{}) }

// Register stores a callback (function value) and calls it later.
func Register(cb func(string) string) string { return cb("x") }

// Run uses a static chain and a closure.
func Run() string {
	f := func() string { return lib.Use("y") }
	return f() + Register(vuln.Callback)
}
