//go:build android && cmfa

package prywarpcore

import (
	mihomoDns "github.com/metacubex/mihomo/dns"
)

func initPlatformDNS() {
	mihomoDns.UpdateSystemDNS([]string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"})
}
