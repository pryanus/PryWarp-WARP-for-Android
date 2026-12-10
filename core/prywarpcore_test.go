package prywarpcore

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/hub/executor"
)

func buildSampleYaml(profile string, i1 string, i2 string, routeAll bool) string {
	endpoints := []struct {
		ip   string
		port int
	}{
		{"162.159.192.8", 500}, {"162.159.195.2", 500},
		{"188.114.99.224", 1002}, {"188.114.97.170", 854},
		{"188.114.98.224", 939}, {"162.159.195.15", 894},
		{"188.114.97.1", 894}, {"162.159.192.1", 894},
		{"8.6.112.4", 500}, {"8.34.70.4", 894},
		{"8.35.211.4", 939}, {"8.39.125.4", 854},
	}

	var b strings.Builder
	b.WriteString(`mixed-port: 10880
bind-address: 127.0.0.1
external-controller: 127.0.0.1:10889
allow-lan: false
mode: rule
log-level: warning
ipv6: false
find-process-mode: always
tcp-concurrent: false
keep-alive-interval: 15
keep-alive-idle: 60

dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:10853
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: false
  respect-rules: false
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "connectivitycheck.gstatic.com"
  default-nameserver:
    - 77.88.8.8
    - 1.1.1.1
    - 8.8.8.8
  proxy-server-nameserver:
    - 77.88.8.8
    - 1.1.1.1
    - 8.8.8.8
  nameserver:
    - 77.88.8.8
    - 1.1.1.1
    - 8.8.8.8

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]

tun:
  enable: true
  stack: gvisor
  file-descriptor: 42
  mtu: 1280
  auto-route: false
  auto-detect-interface: false
  strict-route: false
  dns-hijack:
    - any:53
    - tcp://any:53

proxies:
`)
	var names []string
	for _, ep := range endpoints {
		name := fmt.Sprintf("WARP-%s:%d", ep.ip, ep.port)
		names = append(names, name)
		b.WriteString(fmt.Sprintf(`  - name: "%s"
    type: wireguard
    server: %s
    port: %d
    ip: 172.16.0.2
    ip-version: ipv4
    private-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    reserved: [1, 2, 3]
    udp: true
    mtu: 1280
    persistent-keepalive: 25
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]
    amnezia-wg-option:
      jc: 7
      jmin: 80
      jmax: 600
      s1: 0
      s2: 0
      h1: 1
      h2: 2
      h3: 3
      h4: 4
`, name, ep.ip, ep.port))
		if i1 != "" {
			b.WriteString(fmt.Sprintf("      i1: %q\n", i1))
		}
		if i2 != "" {
			b.WriteString(fmt.Sprintf("      i2: %q\n", i2))
		}
	}

	b.WriteString(`
proxy-groups:
  - name: WARP
    type: url-test
    url: "https://www.youtube.com/generate_204"
    expected-status: 204
    interval: 120
    timeout: 3500
    max-failed-times: 2
    tolerance: 80
    lazy: false
    proxies:
`)
	for _, n := range names {
		b.WriteString(fmt.Sprintf("      - %q\n", n))
	}

	b.WriteString(`
rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,162.159.192.0/20,DIRECT,no-resolve
  - IP-CIDR,188.114.96.0/22,DIRECT,no-resolve
  - IP-CIDR,8.6.112.0/24,DIRECT,no-resolve
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,googlevideo.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,com.google.android.youtube)),REJECT
`)
	if routeAll {
		b.WriteString("  - MATCH,WARP\n")
	} else {
		b.WriteString(`  - PROCESS-NAME,com.spotify.music,WARP
  - PROCESS-NAME,org.telegram.messenger,WARP
  - DOMAIN-SUFFIX,youtube.com,WARP
  - DOMAIN-SUFFIX,googlevideo.com,WARP
  - DOMAIN-SUFFIX,spotify.com,WARP
  - DOMAIN-SUFFIX,scdn.co,WARP
  - DOMAIN,audio-ak-spotify-com.akamaized.net,WARP
  - DOMAIN-SUFFIX,telegram.org,WARP
  - IP-CIDR,149.154.160.0/20,WARP,no-resolve
  - DOMAIN-SUFFIX,twitch.tv,WARP
  - DOMAIN,d2nvs31859zcd8.cloudfront.net,WARP
  - MATCH,DIRECT
`)
	}
	return b.String()
}

func TestMihomoConfigAllProfilesAndModes(t *testing.T) {
	profiles := []struct {
		name string
		i1   string
		i2   string
	}{
		{"turbo", "<r 96>", "<r 48>"},
		{"bigjunk", "<r 128>", ""},
		{"quic", "<b 0xc000000001><r 64>", ""},
		{"hybrid", "<b 0x000100002112a442><r 12>", "<r 128>"},
		{"stun", "<b 0x000100002112a442><r 12>", ""},
		{"dns", "<b 0xabcd0100000100000000000003777777056170706c6503636f6d0000010001>", "<r 96>"},
	}
	for _, p := range profiles {
		for _, routeAll := range []bool{false, true} {
			yaml := buildSampleYaml(p.name, p.i1, p.i2, routeAll)
			cfg, err := executor.ParseWithBytes([]byte(yaml))
			if err != nil {
				t.Fatalf("profile=%s routeAll=%v parse failed: %v", p.name, routeAll, err)
			}
			if _, ok := cfg.Proxies["WARP"]; !ok {
				t.Fatalf("profile=%s missing WARP proxy group", p.name)
			}
			if cfg.General.Tun.FileDescriptor != 42 {
				t.Fatalf("expected Tun.FileDescriptor=42, got %d", cfg.General.Tun.FileDescriptor)
			}
			if !cfg.DNS.Enable || cfg.DNS.EnhancedMode.String() != "fake-ip" {
				t.Fatalf("expected DNS fake-ip enabled")
			}
			if !cfg.Sniffer.Enable {
				t.Fatalf("expected Sniffer enabled")
			}
		}
	}
}

func TestWarpRegistrationFragmentedLive(t *testing.T) {
	raw := RegisterWarpAccountJson()
	var res map[string]any
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("registration failed: %v", res["error"])
	}
	t.Logf("LIVE WARP REG OK: viaIp=%v fragmented=%v ip4=%v", res["viaIp"], res["fragmented"], res["ip4"])
}

func TestMasqueRegistrationAndYamlLive(t *testing.T) {
	raw := RegisterMasqueAccountJson()
	var res map[string]any
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("invalid masque json: %v", err)
	}
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("masque registration failed: %v", res["error"])
	}
	priv, _ := res["privateKey"].(string)
	pub, _ := res["peerPublicKey"].(string)
	ip4, _ := res["ip4"].(string)
	if priv == "" || pub == "" || ip4 == "" {
		t.Fatalf("missing masque fields: priv=%d pub=%d ip4=%q", len(priv), len(pub), ip4)
	}
	if strings.Contains(pub, "BEGIN") {
		t.Fatalf("peerPublicKey must be raw base64 SPKI, not PEM")
	}

	yaml := fmt.Sprintf(`mixed-port: 10880
bind-address: 127.0.0.1
allow-lan: false
mode: rule
log-level: error
ipv6: false

proxies:
  - name: "MASQUE-162.159.198.2:443"
    type: masque
    server: 162.159.198.2
    port: 443
    private-key: "%s"
    public-key: "%s"
    ip: "%s"
    network: h2
    sni: "www.apple.com"
    mtu: 1280
    udp: true
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]

proxy-groups:
  - name: WARP
    type: url-test
    url: "https://www.youtube.com/generate_204"
    expected-status: 204
    interval: 90
    timeout: 4500
    tolerance: 70
    lazy: false
    proxies:
      - "MASQUE-162.159.198.2:443"

rules:
  - MATCH,WARP
`, priv, pub, ip4)

	cfg, err := executor.ParseWithBytes([]byte(yaml))
	if err != nil {
		t.Fatalf("masque yaml parse failed: %v", err)
	}
	if _, ok := cfg.Proxies["WARP"]; !ok {
		t.Fatalf("missing WARP group in masque config")
	}
	t.Logf("LIVE MASQUE REG + YAML PARSE OK: viaIp=%v ip4=%v pubLen=%d", res["viaIp"], ip4, len(pub))
}

func TestCancelProbeSafety(t *testing.T) {
	CancelProbe()
	CancelProbe()
}
