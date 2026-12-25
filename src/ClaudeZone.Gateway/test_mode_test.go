package main

// CZ-14: Local loopback test targets are ONLY permitted inside `go test` binaries, NEVER in production ClaudeZone.Gateway.exe!
func init() {
	allowLocalTestTargetsBuildFlag = true
}
