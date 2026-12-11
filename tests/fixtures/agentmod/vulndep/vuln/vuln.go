// Package vuln plays the "vulnerable dependency" in the reachindex / agent fixture.
package vuln

import "net"

// Parse is a vulnerable function that the app calls directly (static chain).
func Parse(s string) string { return s }

// Callback is vulnerable and only reached through a function value.
func Callback(s string) string { return s }

// Unreached is vulnerable but only called from dependency code nobody reaches.
func Unreached() {}

// Listener is reached only through the net.Listener interface.
type Listener struct{}

func (l *Listener) Accept() (net.Conn, error) { return nil, nil } // vulnerable method
func (l *Listener) Close() error              { return nil }
func (l *Listener) Addr() net.Addr            { return nil }
