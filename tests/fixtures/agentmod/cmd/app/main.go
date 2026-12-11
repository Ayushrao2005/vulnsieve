package main

import "example.com/agentmod/internal/svc"

func main() {
	svc.Start()
	println(svc.Run())
}
