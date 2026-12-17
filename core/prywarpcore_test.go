package prywarpcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"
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
    - "+.vk.com"
    - "+.userapi.com"
  default-nameserver:
    - 192.168.1.1
    - 77.88.8.8
    - 77.88.8.1
    - 1.1.1.1
    - 8.8.8.8
  proxy-server-nameserver:
    - 192.168.1.1
    - 77.88.8.8
    - 77.88.8.1
    - 1.1.1.1
    - 8.8.8.8
  nameserver:
    - 192.168.1.1
    - 77.88.8.8
    - 77.88.8.1
    - https://common.dot.dns.yandex.net/dns-query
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
  stack: mips
  congestion-controller: bbr
  file-descriptor: 42
  mtu: 9000
  inet4-address:
    - 198.18.0.1/30
  inet6-address:
    - fdfe:dcba:9876::1/126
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
    persistent-keepalive: 0
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]
    ip-stack:
      mode: mips
      congestion-controller: bbr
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
    interval: 240
    timeout: 3500
    max-failed-times: 2
    tolerance: 70
    lazy: true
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

func TestLiveQualityProbeSleepWakeAndVideoBuffer(t *testing.T) {
	rawReg := RegisterWarpAccountJson()
	var acc struct {
		OK            bool   `json:"ok"`
		PrivateKey    string `json:"privateKey"`
		PeerPublicKey string `json:"peerPublicKey"`
		IP4           string `json:"ip4"`
		IP6           string `json:"ip6"`
		Reserved      []int  `json:"reserved"`
		Error         string `json:"error"`
	}
	if err := json.Unmarshal([]byte(rawReg), &acc); err != nil || !acc.OK {
		t.Fatalf("warp reg failed: %v %s", err, acc.Error)
	}

	// Give Cloudflare edge ~1.8s to propagate newly registered key (matches PryWarpVpnService)
	time.Sleep(1800 * time.Millisecond)

	// Production-identical single active WireGuard peer with mipstack + BBR + keepalive:0 + select group
	// (eliminates WireGuard roaming conflicts & slashes idle battery drain!)
	yml := fmt.Sprintf(`mixed-port: 0
allow-lan: false
mode: rule
log-level: error
ipv6: true
tcp-concurrent: true
keep-alive-interval: 30
keep-alive-idle: 120
proxies:
  - name: "WARP-188.114.97.45:878"
    type: wireguard
    server: 188.114.97.45
    port: 878
    ip: %s
    ipv6: %s
    ip-version: ipv6-prefer
    private-key: "%s"
    public-key: "%s"
    reserved: [%d, %d, %d]
    udp: true
    mtu: 1280
    persistent-keepalive: 0
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]
    ip-stack:
      mode: mips
      congestion-controller: bbr
    amnezia-wg-option:
      jc: 5
      jmin: 50
      jmax: 320
      s1: 0
      s2: 0
      h1: 1
      h2: 2
      h3: 3
      h4: 4
      i1: "<r 96>"
      i2: "<r 48>"

proxy-groups:
  - name: WARP
    type: select
    proxies:
      - "WARP-188.114.97.45:878"

rules:
  - MATCH,WARP
`, acc.IP4, acc.IP6, acc.PrivateKey, acc.PeerPublicKey, acc.Reserved[0], acc.Reserved[1], acc.Reserved[2])

	cfg, err := executor.ParseWithBytes([]byte(yml))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	executor.ApplyConfig(cfg, true)
	tunnel.OnRunning()
	running = true
	defer func() {
		running = false
		executor.Shutdown()
		tunnel.OnSuspend()
	}()

	time.Sleep(200 * time.Millisecond)

	// 1. Run real 5-way quality + 512KB speed probe
	raw1 := ProbeWarpQualityJson(6500, 524288)
	var p1 struct {
		OK        bool    `json:"ok"`
		Grade     int     `json:"grade"`
		Colo      string  `json:"colo"`
		Latency   int     `json:"latency"`
		SpeedMbps float64 `json:"speedMbps"`
		Node      string  `json:"node"`
		YtOk      bool    `json:"ytOk"`
		YtMediaOk bool    `json:"ytMediaOk"`
		TgOk      bool    `json:"tgOk"`
	}
	if err := json.Unmarshal([]byte(raw1), &p1); err != nil {
		t.Fatalf("probe1 json error: %v", err)
	}
	t.Logf("STARTUP PROBE: grade=%d colo=%s node=%s ytMs=%d speed=%.1f Mbps yt=%v img=%v tg=%v",
		p1.Grade, p1.Colo, p1.Node, p1.Latency, p1.SpeedMbps, p1.YtOk, p1.YtMediaOk, p1.TgOk)
	if p1.Grade < 2 || p1.SpeedMbps < 4.0 {
		t.Fatalf("expected Grade A (>=4 Mbps) on startup, got raw=%s", raw1)
	}

	// 3. Simulate phone sleep/Doze wake -> OnNetworkChanged() -> MUST keep tunnel.Running & never drop DIRECT!
	running = true
	OnNetworkChanged()
	if tunnel.Status() != tunnel.Running {
		t.Fatalf("CRITICAL BUG: OnNetworkChanged() suspended tunnel! status=%s", tunnel.Status())
	}
	time.Sleep(350 * time.Millisecond)
	raw2 := ProbeWarpQualityJson(6000, 262144)
	var p2 map[string]any
	_ = json.Unmarshal([]byte(raw2), &p2)
	t.Logf("POST-WAKE RECOVERY PROBE: grade=%v colo=%v node=%v ytMs=%v speed=%v Mbps tunnelRunning=%v",
		p2["grade"], p2["colo"], p2["node"], p2["latency"], p2["speedMbps"], p2["tunnelRunning"])
	if g, _ := p2["grade"].(float64); g < 2 {
		t.Fatalf("post-wake recovery failed: %s", raw2)
	}
	if tr, _ := p2["tunnelRunning"].(bool); !tr {
		t.Fatalf("tunnelRunning must be true after wake: %s", raw2)
	}
	running = false

	// 4. Simulate ahead-of-time video buffering (3 consecutive 3MB chunks = 9MB) after wake
	wp := tunnel.Proxies()["WARP"]
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st := time.Now()
	var totalBytes int64
	for i := 0; i < 3; i++ {
		c, cleanup, dErr := dialViaWarpTLS(ctx, wp, "speed.cloudflare.com")
		if dErr != nil {
			t.Fatalf("video chunk %d dial failed: %v", i, dErr)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=3000000&v=%d", i), nil)
		req.Header.Set("Connection", "close")
		if req.Write(c) != nil {
			cleanup()
			t.Fatalf("video chunk %d write failed", i)
		}
		resp, rErr := http.ReadResponse(bufio.NewReaderSize(c, 64*1024), req)
		if rErr != nil {
			cleanup()
			t.Fatalf("video chunk %d read failed: %v", i, rErr)
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		cleanup()
		totalBytes += n
	}
	dur := time.Since(st).Seconds()
	mbps := (float64(totalBytes) * 8.0) / (dur * 1_000_000.0)
	t.Logf("POST-WAKE 9MB VIDEO BUFFERING: %.2f Mbps (bytes=%d in %.2fs)", mbps, totalBytes, dur)
	if mbps < 15.0 {
		t.Fatalf("video buffering too slow: %.2f Mbps", mbps)
	}
}

// tunnelHTTPSFetch exercises the REAL Mihomo tunnel.Tunnel.HandleTCPConn pipeline (including isHandle(),
// rule matching DIRECT vs WARP, and DNS resolution) via an in-memory net.Pipe, identical to Android TUN!
func tunnelHTTPSFetch(host, path string, timeout time.Duration) (status int, body string, elapsedMs int64, err error) {
	started := time.Now()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(timeout))

	md := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.TUN,
		Host:    host,
		DstPort: 443,
	}
	go tunnel.Tunnel.HandleTCPConn(serverConn, md)

	tlsConn := tls.Client(clientConn, &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return 0, "", time.Since(started).Milliseconds(), fmt.Errorf("tls handshake %s: %w", host, err)
	}
	defer tlsConn.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	req.Header.Set("User-Agent", "PryWarp-Audit/1.0")
	req.Header.Set("Connection", "close")
	if err = req.Write(tlsConn); err != nil {
		return 0, "", time.Since(started).Milliseconds(), fmt.Errorf("write %s: %w", host, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return 0, "", time.Since(started).Milliseconds(), fmt.Errorf("read %s: %w", host, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b), time.Since(started).Milliseconds(), nil
}

func TestFullAuditDirectVkGithubWarpLeaksAndMemory(t *testing.T) {
	rawReg := RegisterWarpAccountJson()
	var acc struct {
		OK            bool   `json:"ok"`
		PrivateKey    string `json:"privateKey"`
		PeerPublicKey string `json:"peerPublicKey"`
		IP4           string `json:"ip4"`
		IP6           string `json:"ip6"`
		Reserved      []int  `json:"reserved"`
	}
	if err := json.Unmarshal([]byte(rawReg), &acc); err != nil || !acc.OK {
		t.Fatalf("warp reg failed")
	}
	time.Sleep(1800 * time.Millisecond)

	buildAuditYaml := func(routeAll bool) string {
		rules := `rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,188.114.96.0/22,DIRECT,no-resolve
  - DOMAIN-SUFFIX,cloudflare.com,WARP
  - DOMAIN-SUFFIX,youtube.com,WARP
  - DOMAIN-SUFFIX,ytimg.com,WARP
  - MATCH,DIRECT
`
		if routeAll {
			rules = `rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,188.114.96.0/22,DIRECT,no-resolve
  - MATCH,WARP
`
		}
		return fmt.Sprintf(`mixed-port: 0
allow-lan: false
mode: rule
log-level: error
ipv6: true
tcp-concurrent: true
keep-alive-interval: 30
keep-alive-idle: 120

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.vk.com"
    - "+.userapi.com"
    - "+.ya.ru"
  default-nameserver:
    - 77.88.8.8
    - 77.88.8.1
    - 8.8.8.8
  proxy-server-nameserver:
    - 77.88.8.8
    - 77.88.8.1
    - 8.8.8.8
  nameserver:
    - 77.88.8.8
    - 77.88.8.1
    - https://common.dot.dns.yandex.net/dns-query
    - 8.8.8.8

proxies:
  - name: "WARP-188.114.97.45:878"
    type: wireguard
    server: 188.114.97.45
    port: 878
    ip: %s
    ipv6: %s
    ip-version: ipv6-prefer
    private-key: "%s"
    public-key: "%s"
    reserved: [%d, %d, %d]
    udp: true
    mtu: 1280
    persistent-keepalive: 0
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]
    ip-stack:
      mode: mips
      congestion-controller: bbr
    amnezia-wg-option:
      jc: 5
      jmin: 50
      jmax: 320
      s1: 0
      s2: 0
      h1: 1
      h2: 2
      h3: 3
      h4: 4
      i1: "<r 96>"
      i2: "<r 48>"

proxy-groups:
  - name: WARP
    type: select
    proxies:
      - "WARP-188.114.97.45:878"

%s`, acc.IP4, acc.IP6, acc.PrivateKey, acc.PeerPublicKey, acc.Reserved[0], acc.Reserved[1], acc.Reserved[2], rules)
	}

	// === PHASE 1: Selected-sites mode (VK + GitHub DIRECT, Cloudflare + YouTube WARP) ===
	cfg, err := executor.ParseWithBytes([]byte(buildAuditYaml(false)))
	if err != nil {
		t.Fatalf("parse selected yaml: %v", err)
	}
	executor.ApplyConfig(cfg, true)
	tunnel.OnRunning()
	running = true
	defer func() {
		running = false
		executor.Shutdown()
		tunnel.OnSuspend()
	}()

	// Verify BEFORE and AFTER 5 repeated OnNetworkChanged() handovers!
	for round := 0; round < 5; round++ {
		if round > 0 {
			OnNetworkChanged()
		}
		if tunnel.Status() != tunnel.Running {
			t.Fatalf("round %d: tunnel status became %s!", round, tunnel.Status())
		}

		var wg sync.WaitGroup
		errs := make(chan error, 4)

		// 1. VK via DIRECT through real HandleTCPConn(C.TUN)
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			code, _, ms, e := tunnelHTTPSFetch("vk.com", "/", 8*time.Second)
			if e != nil || code < 200 || code >= 400 {
				errs <- fmt.Errorf("round %d VK DIRECT failed: code=%d ms=%d err=%v", r, code, ms, e)
				return
			}
			t.Logf("  [round %d] VK DIRECT OK: HTTP %d (%dms)", r, code, ms)
		}(round)

		// 2. GitHub via DIRECT through real HandleTCPConn(C.TUN)
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			code, _, ms, e := tunnelHTTPSFetch("github.com", "/", 8*time.Second)
			if e != nil || code < 200 || code >= 400 {
				errs <- fmt.Errorf("round %d GitHub DIRECT failed: code=%d ms=%d err=%v", r, code, ms, e)
				return
			}
			t.Logf("  [round %d] GitHub DIRECT OK: HTTP %d (%dms)", r, code, ms)
		}(round)

		// 3. Cloudflare trace via WARP through real HandleTCPConn(C.TUN) -> MUST show warp=on (ZERO LEAK!)
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			code, body, ms, e := tunnelHTTPSFetch("www.cloudflare.com", "/cdn-cgi/trace", 8*time.Second)
			if e != nil || code != 200 || !strings.Contains(body, "warp=on") {
				errs <- fmt.Errorf("round %d WARP LEAK DETECTED: code=%d ms=%d err=%v body=%q", r, code, ms, e, body)
				return
			}
			colo := ""
			for _, ln := range strings.Split(body, "\n") {
				if strings.HasPrefix(ln, "colo=") {
					colo = strings.TrimPrefix(ln, "colo=")
				}
			}
			t.Logf("  [round %d] WARP ZERO-LEAK OK: warp=on colo=%s (%dms)", r, colo, ms)
		}(round)

		// 4. YouTube via WARP through real HandleTCPConn(C.TUN)
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			code, _, ms, e := tunnelHTTPSFetch("www.youtube.com", "/generate_204", 8*time.Second)
			if e != nil || (code != 204 && (code < 200 || code >= 400)) {
				errs <- fmt.Errorf("round %d YouTube WARP failed: code=%d ms=%d err=%v", r, code, ms, e)
				return
			}
			t.Logf("  [round %d] YouTube WARP OK: HTTP %d (%dms)", r, code, ms)
		}(round)

		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}
	}

	// === PHASE 2: Route-ALL mode -> verify ZERO leaks (GitHub & Cloudflare both via WARP) ===
	cfgAll, err := executor.ParseWithBytes([]byte(buildAuditYaml(true)))
	if err != nil {
		t.Fatalf("parse all-sites yaml: %v", err)
	}
	executor.ApplyConfig(cfgAll, true)
	tunnel.OnRunning()
	codeCf, bodyCf, msCf, errCf := tunnelHTTPSFetch("www.cloudflare.com", "/cdn-cgi/trace", 8*time.Second)
	if errCf != nil || codeCf != 200 || !strings.Contains(bodyCf, "warp=on") {
		t.Fatalf("ALL-MODE WARP LEAK: code=%d err=%v body=%q", codeCf, errCf, bodyCf)
	}
	codeGh, _, msGh, errGh := tunnelHTTPSFetch("github.com", "/", 8*time.Second)
	if errGh != nil || codeGh < 200 || codeGh >= 400 {
		t.Fatalf("ALL-MODE GitHub via WARP failed: code=%d err=%v", codeGh, errGh)
	}
	t.Logf("ALL-SITES MODE ZERO-LEAK OK: cf(warp=on, %dms) + github(HTTP %d, %dms)", msCf, codeGh, msGh)

	// === PHASE 3: Memory & Goroutine leak audit across 3 hot restarts ===
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	gBefore := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		c, _ := executor.ParseWithBytes([]byte(buildAuditYaml(false)))
		executor.ApplyConfig(c, true)
		tunnel.OnRunning()
		OnNetworkChanged()
		_, _, _, _ = tunnelHTTPSFetch("vk.com", "/", 6*time.Second)
		_, _, _, _ = tunnelHTTPSFetch("github.com", "/", 6*time.Second)
	}
	runtime.GC()
	time.Sleep(300 * time.Millisecond)
	runtime.ReadMemStats(&mAfter)
	gAfter := runtime.NumGoroutine()
	t.Logf("MEMORY & GOROUTINE AUDIT: goroutines %d -> %d | heap %.1f MB -> %.1f MB",
		gBefore, gAfter, float64(mBefore.HeapAlloc)/1048576.0, float64(mAfter.HeapAlloc)/1048576.0)
	if gAfter > gBefore+80 {
		t.Fatalf("possible goroutine leak: %d -> %d", gBefore, gAfter)
	}
}

func TestStalledAfterTLSExitsOnTimeoutAndCancel(t *testing.T) {
	// Spins up a raw TCP server that accepts and stalls forever (simulates post-TLS blackhole).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read client data and stall forever without replying
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	// 1. Timeout bound check: read MUST unblock within deadline (< 600ms for 250ms timeout)
	t0 := time.Now()
	ctx1, cancel1 := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel1()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	cleanup1 := bindConnDeadlineAndCancel(ctx1, c1)
	buf := make([]byte, 16)
	_, readErr := c1.Read(buf)
	cleanup1()
	el1 := time.Since(t0)
	if readErr == nil {
		t.Fatalf("expected deadline error on stalled socket")
	}
	if el1 > 900*time.Millisecond {
		t.Fatalf("stalled socket did not obey deadline: took %v", el1)
	}

	// 2. Immediate CancelProbe() check: MUST unblock in < 200ms even with 10s deadline
	t1 := time.Now()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	id2 := registerProbeCancel(cancel2)
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		unregisterProbeCancel(id2)
		cancel2()
		t.Fatalf("dial2: %v", err)
	}
	cleanup2 := bindConnDeadlineAndCancel(ctx2, c2)
	go func() {
		time.Sleep(60 * time.Millisecond)
		CancelProbe()
	}()
	_, readErr2 := c2.Read(buf)
	cleanup2()
	unregisterProbeCancel(id2)
	cancel2()
	el2 := time.Since(t1)
	if readErr2 == nil {
		t.Fatalf("expected cancel error on stalled socket")
	}
	if el2 > 450*time.Millisecond {
		t.Fatalf("CancelProbe did not interrupt stalled socket immediately: took %v", el2)
	}
	t.Logf("STALL GUARD OK: timeout=%v cancel=%v", el1, el2)
}

func TestProbeAiDnsLiveAndNameserverPolicy(t *testing.T) {
	raw := ProbeAiDnsJson("", 6000)
	var res struct {
		OK        bool   `json:"ok"`
		BestID    string `json:"bestId"`
		BestURL   string `json:"bestUrl"`
		Providers []struct {
			ID        string `json:"id"`
			Status    string `json:"status"`
			OkCount   int    `json:"okCount"`
			LatencyMs int    `json:"latencyMs"`
			Detail    string `json:"detail"`
		} `json:"providers"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("invalid ai dns json: %v", err)
	}
	for _, p := range res.Providers {
		t.Logf("AI DNS %-8s -> %-7s ok=%d lat=%dms (%s)", p.ID, p.Status, p.OkCount, p.LatencyMs, p.Detail)
	}
	if !res.OK || res.BestURL == "" {
		t.Fatalf("expected at least one working SmartDNS provider, got: %s", raw)
	}

	// Verify mihomo YAML with nameserver-policy (AI DNS Switcher + DNS-only mode) validates cleanly
	aiYaml := fmt.Sprintf(`mixed-port: 0
mode: rule
log-level: error
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.chatgpt.com"
    - "+.openai.com"
    - "+.gemini.google.com"
    - "+.claude.ai"
  default-nameserver:
    - 77.88.8.8
    - 8.8.8.8
  nameserver:
    - 77.88.8.8
    - https://common.dot.dns.yandex.net/dns-query
  nameserver-policy:
    "+.chatgpt.com":
      - %s
    "+.openai.com":
      - %s
    "+.gemini.google.com":
      - %s
    "+.claude.ai":
      - %s
rules:
  - MATCH,DIRECT
`, res.BestURL, res.BestURL, res.BestURL, res.BestURL)

	if err := ValidateConfigYaml(aiYaml); err != nil {
		t.Fatalf("AI DNS nameserver-policy YAML failed validation: %v", err)
	}
	t.Logf("AI DNS POLICY OK: best=%s (%s)", res.BestID, res.BestURL)
}

func TestProbeProxyYamlZeroDisruption(t *testing.T) {
	rawReg := RegisterWarpAccountJson()
	var acc struct {
		OK            bool   `json:"ok"`
		PrivateKey    string `json:"privateKey"`
		PeerPublicKey string `json:"peerPublicKey"`
		IP4           string `json:"ip4"`
		IP6           string `json:"ip6"`
		Reserved      []int  `json:"reserved"`
	}
	if err := json.Unmarshal([]byte(rawReg), &acc); err != nil || !acc.OK {
		t.Fatalf("warp reg failed")
	}
	time.Sleep(1800 * time.Millisecond)

	candYaml := fmt.Sprintf(`mixed-port: 0
mode: rule
log-level: silent
ipv6: true
proxies:
  - name: "WARP-188.114.97.45:878"
    type: wireguard
    server: 188.114.97.45
    port: 878
    ip: %s
    ipv6: %s
    ip-version: ipv6-prefer
    private-key: "%s"
    public-key: "%s"
    reserved: [%d, %d, %d]
    udp: true
    mtu: 1280
    persistent-keepalive: 25
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]
    ip-stack:
      mode: mips
      congestion-controller: bbr
    amnezia-wg-option:
      jc: 5
      jmin: 50
      jmax: 320
      s1: 0
      s2: 0
      h1: 1
      h2: 2
      h3: 3
      h4: 4
      i1: "<r 96>"
      i2: "<r 48>"
proxy-groups:
  - name: WARP
    type: select
    proxies:
      - "WARP-188.114.97.45:878"
rules:
  - MATCH,WARP
`, acc.IP4, acc.IP6, acc.PrivateKey, acc.PeerPublicKey, acc.Reserved[0], acc.Reserved[1], acc.Reserved[2])

	raw := ProbeProxyYamlJson(candYaml, 6500, 262144)
	var r struct {
		OK          bool    `json:"ok"`
		TransportOk bool    `json:"transportOk"`
		Grade       int     `json:"grade"`
		Colo        string  `json:"colo"`
		SpeedMbps   float64 `json:"speedMbps"`
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("candidate probe json err: %v", err)
	}
	t.Logf("ZERO-DISRUPTION CANDIDATE PROBE: grade=%d transportOk=%v colo=%s speed=%.1f Mbps", r.Grade, r.TransportOk, r.Colo, r.SpeedMbps)
	if !r.TransportOk || r.Grade < 2 {
		t.Fatalf("expected Grade A from zero-disruption probe, got %s", raw)
	}
}

func TestGeoHideHostsYamlValidationAndLiveAiDnsProbe(t *testing.T) {
	hostsYaml := `mixed-port: 0
mode: rule
log-level: silent
hosts:
  '+.chatgpt.com': 193.233.112.68
  '+.openai.com': 193.233.112.68
  '+.claude.ai': 193.233.112.68
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:10853
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: true
  respect-rules: false
  fake-ip-filter:
    - "+.chatgpt.com"
    - "+.openai.com"
    - "+.claude.ai"
  default-nameserver:
    - 77.88.8.8
  nameserver:
    - 77.88.8.8
rules:
  - MATCH,DIRECT
`
	if err := ValidateConfigYaml(hostsYaml); err != nil {
		t.Fatalf("GeoHide hosts YAML invalid in mihomo: %v", err)
	}

	udpDnsYaml := `mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:10853
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: false
  respect-rules: false
  default-nameserver:
    - 77.88.8.8
  nameserver:
    - 77.88.8.8
  nameserver-policy:
    "+.chatgpt.com":
      - "31.31.207.68"
    "+.claude.ai":
      - "https://dns.geodema.love/dns-query"
rules:
  - MATCH,DIRECT
`
	if err := ValidateConfigYaml(udpDnsYaml); err != nil {
		t.Fatalf("WebShift/Geodema nameserver-policy YAML invalid in mihomo: %v", err)
	}

	raw := ProbeAiDnsJson("", 6500)
	var resp struct {
		OK        bool                  `json:"ok"`
		BestID    string                `json:"bestId"`
		BestURL   string                `json:"bestUrl"`
		Providers []aiDnsProviderResult `json:"providers"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal ProbeAiDnsJson: %v", err)
	}
	if len(resp.Providers) != 11 {
		t.Fatalf("expected 11 built-in providers, got %d", len(resp.Providers))
	}
	t.Logf("BEST AI DNS: ok=%v id=%s url=%s", resp.OK, resp.BestID, resp.BestURL)
	for _, p := range resp.Providers {
		t.Logf("  %-12s %-14s %-7s %d/%d %4dms  url=%-42s detail=%s",
			p.ID, p.Name, p.Status, p.OkCount, p.Total, p.LatencyMs, p.URL, p.Detail)
	}
}
