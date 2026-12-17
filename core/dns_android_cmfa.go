//go:build android && cmfa

package prywarpcore

import (
	"strings"

	mihomoDns "github.com/metacubex/mihomo/dns"
)

func initPlatformDNS() {
	mihomoDns.UpdateSystemDNS([]string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"})
}

func updatePlatformDNSServers(servers []string) {
	clean := make([]string, 0, len(servers)+2)
	seen := make(map[string]bool, len(servers)+2)
	for _, s := range servers {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if !strings.Contains(t, ":") {
			t = t + ":53"
		}
		if !seen[t] {
			seen[t] = true
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		clean = []string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"}
	}
	mihomoDns.UpdateSystemDNS(clean)
}
