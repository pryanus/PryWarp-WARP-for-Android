//go:build !(android && cmfa)

package prywarpcore

func initPlatformDNS() {}

func updatePlatformDNSServers(_ []string) {}
