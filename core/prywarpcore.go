package prywarpcore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"golang.org/x/crypto/curve25519"
)

// PlatformBridge is implemented on the Android Kotlin side (VpnService).
type PlatformBridge interface {
	Protect(fd int) bool
	FindPackageName(protocol int, srcIP string, srcPort int, dstIP string, dstPort int) string
	OnLog(level string, message string)
}

var (
	mu            sync.Mutex
	running       bool
	activeBridge  PlatformBridge
	logSubOnce    sync.Once
	probeMu       sync.Mutex
	probeSeq      uint64
	probeCancels  = map[uint64]context.CancelFunc{}
	dnsMu         sync.RWMutex
	fallbackDns   = []string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"}
)

func getBridgeSnapshot() PlatformBridge {
	mu.Lock()
	b := activeBridge
	mu.Unlock()
	return b
}

func protectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 4 * time.Second,
		Control: func(netw, addr string, raw syscall.RawConn) error {
			b := getBridgeSnapshot()
			if b == nil || strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "[::1]") {
				return nil
			}
			_ = raw.Control(func(fd uintptr) {
				_ = b.Protect(int(fd))
			})
			return nil
		},
	}
	return d.DialContext(ctx, network, address)
}

// bindConnDeadlineAndCancel strictly enforces ctx deadline AND closes conn immediately when ctx is canceled,
// guaranteeing req.Write / http.ReadResponse / io.Copy NEVER hang after a completed TLS handshake.
func bindConnDeadlineAndCancel(ctx context.Context, c net.Conn) func() {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	}
	stop := context.AfterFunc(ctx, func() {
		_ = c.Close()
	})
	return func() {
		stop()
		_ = c.Close()
	}
}

func registerProbeCancel(cancel context.CancelFunc) uint64 {
	probeMu.Lock()
	probeSeq++
	id := probeSeq
	probeCancels[id] = cancel
	probeMu.Unlock()
	return id
}

func unregisterProbeCancel(id uint64) {
	probeMu.Lock()
	delete(probeCancels, id)
	probeMu.Unlock()
}

// UpdatePlatformDns pushes the active physical network's IPv4 DNS servers into Go and Mihomo.
func UpdatePlatformDns(csvServers string) {
	parts := strings.Split(csvServers, ",")
	clean := make([]string, 0, len(parts)+3)
	seen := make(map[string]bool, len(parts)+3)
	add := func(raw string) {
		t := strings.TrimSpace(raw)
		if t == "" {
			return
		}
		if !strings.Contains(t, ":") {
			t = t + ":53"
		}
		if !seen[t] {
			seen[t] = true
			clean = append(clean, t)
		}
	}
	for _, p := range parts {
		add(p)
	}
	for _, def := range []string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"} {
		add(def)
	}
	dnsMu.Lock()
	fallbackDns = clean
	dnsMu.Unlock()
	updatePlatformDNSServers(clean)
}

func init() {
	// Android has no /etc/resolv.conf; Go's default resolver otherwise fails on 127.0.0.1:53.
	// Honor caller network (udp vs tcp) and protect sockets via active VpnService bridge.
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialNet := network
			if dialNet == "" {
				dialNet = "udp4"
			}
			dnsMu.RLock()
			servers := append([]string(nil), fallbackDns...)
			dnsMu.RUnlock()
			var lastErr error
			for _, srv := range servers {
				conn, err := protectedDialContext(ctx, dialNet, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func initLogForwarder() {
	logSubOnce.Do(func() {
		sub := log.Subscribe()
		go func() {
			for ev := range sub {
				if ev.LogLevel == log.DEBUG || ev.LogLevel == log.SILENT {
					continue
				}
				mu.Lock()
				b := activeBridge
				mu.Unlock()
				if b != nil {
					b.OnLog(ev.LogLevel.String(), ev.Payload)
				}
			}
		}()
	})
}

// Start initializes Mihomo with the provided YAML (including Android VpnService tun file-descriptor).
func Start(homeDir string, configYaml string, bridge PlatformBridge) error {
	mu.Lock()
	defer mu.Unlock()

	debug.SetMemoryLimit(128 * 1024 * 1024)
	debug.SetGCPercent(75)

	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("mkdir homeDir: %w", err)
	}

	CancelProbe()

	if running {
		statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
			_ = c.Close()
			return true
		})
		listener.Cleanup()
		running = false
	}

	activeBridge = bridge
	initLogForwarder()
	initPlatformDNS()
	C.SetHomeDir(homeDir)

	// Protect every outbound socket opened by Mihomo from looping into Android TUN.
	// Note: PryWarp itself is also excluded via VpnService.Builder.addDisallowedApplication(),
	// so protect() is best-effort and must not abort loopback or already-excluded sockets on MIUI/Android.
	dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		mu.Lock()
		b := activeBridge
		mu.Unlock()
		if b == nil {
			return nil
		}
		if strings.HasPrefix(address, "127.") || strings.HasPrefix(address, "[::1]") {
			return nil
		}
		_ = conn.Control(func(fd uintptr) {
			_ = b.Protect(int(fd))
		})
		return nil
	}

	// Resolve Android package names for PROCESS-NAME per-app routing rules
	process.DefaultPackageNameResolver = func(metadata *C.Metadata) (string, error) {
		mu.Lock()
		b := activeBridge
		mu.Unlock()
		if b == nil || metadata == nil {
			return "", process.ErrNotFound
		}
		proto := 6 // IPPROTO_TCP
		if metadata.NetWork == C.UDP {
			proto = 17 // IPPROTO_UDP
		}
		srcIP := ""
		if metadata.SrcIP.IsValid() {
			srcIP = metadata.SrcIP.Unmap().String()
		}
		dstIP := ""
		if metadata.DstIP.IsValid() {
			dstIP = metadata.DstIP.Unmap().String()
		}
		if srcIP == "" || dstIP == "" {
			return "", process.ErrNotFound
		}
		pkg := b.FindPackageName(proto, srcIP, int(metadata.SrcPort), dstIP, int(metadata.DstPort))
		if pkg == "" {
			return "", process.ErrNotFound
		}
		return pkg, nil
	}

	cfg, err := executor.ParseWithBytes([]byte(configYaml))
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	executor.ApplyConfig(cfg, true)
	tunnel.OnRunning()
	running = true
	return nil
}

// Stop cleanly shuts down listeners (including TUN FD) and closes active connections.
func Stop() {
	CancelProbe()
	mu.Lock()
	defer mu.Unlock()
	if !running {
		return
	}
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
	executor.Shutdown()
	tunnel.OnSuspend()
	running = false
	runtime.GC()
}

// IsRunning returns whether Mihomo is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}

// OnNetworkChanged cleanly refreshes OS interface cache & DNS connections on Android Wi-Fi <-> LTE
// handovers and screen wake WITHOUT suspending the tunnel or racing with Stop().
func OnNetworkChanged() {
	mu.Lock()
	defer mu.Unlock()
	if !running {
		return
	}
	iface.FlushCache()
	resolver.ResetConnection()
	resolver.ClearCache()
	if tunnel.Status() != tunnel.Running {
		tunnel.OnRunning()
	}
}

// ValidateConfigYaml validates YAML syntax and proxy definitions BEFORE replacing Android TUN.
func ValidateConfigYaml(configYaml string) error {
	cfg, err := executor.ParseWithBytes([]byte(configYaml))
	if err != nil {
		return err
	}
	for _, p := range cfg.Proxies {
		if p != nil {
			_ = p.Close()
		}
	}
	return nil
}

// CancelProbe immediately interrupts all in-flight probes so Stop/Cancel/Reconnect never blocks.
func CancelProbe() {
	probeMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(probeCancels))
	for _, c := range probeCancels {
		if c != nil {
			cancels = append(cancels, c)
		}
	}
	probeMu.Unlock()
	for _, c := range cancels {
		c()
	}
}

// WarmupWarpGroup triggers one initial url-test pass on the WARP group even when lazy:true is set.
func WarmupWarpGroup() {
	mu.Lock()
	isRun := running
	mu.Unlock()
	if !isRun {
		return
	}
	proxies := tunnel.Proxies()
	if warpProxy, ok := proxies["WARP"]; ok && warpProxy != nil {
		_ = warpProxy.Unwrap(&C.Metadata{}, true)
	}
}

// GetWarpStatusJson returns active WARP node name and delay info as JSON.
func GetWarpStatusJson() string {
	mu.Lock()
	isRun := running
	mu.Unlock()
	if !isRun {
		return `{"node":"","delay":0}`
	}
	proxies := tunnel.Proxies()
	warpProxy, ok := proxies["WARP"]
	if !ok || warpProxy == nil {
		return `{"node":"","delay":0}`
	}
	nowName := ""
	delay := uint16(0)
	if child := warpProxy.Unwrap(&C.Metadata{}, false); child != nil {
		nowName = child.Name()
		delay = child.LastDelayForTestUrl("https://www.youtube.com/generate_204")
		if delay == 0 {
			delay = child.LastDelayForTestUrl("https://www.cloudflare.com/cdn-cgi/trace")
		}
	}
	out, _ := json.Marshal(map[string]any{
		"node":  nowName,
		"delay": delay,
	})
	return string(out)
}

func dialViaWarpTLS(ctx context.Context, warpProxy C.Proxy, host string) (net.Conn, func(), error) {
	md := &C.Metadata{
		NetWork: C.TCP,
		Host:    host,
		DstPort: 443,
	}
	rawConn, err := warpProxy.DialContext(ctx, md)
	if err != nil {
		return nil, nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          warpCertPool(),
	})
	cleanup := bindConnDeadlineAndCancel(ctx, tlsConn)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		cleanup()
		return nil, nil, err
	}
	return tlsConn, cleanup, nil
}

func isLocalFilteredColo(colo string) bool {
	switch strings.ToUpper(strings.TrimSpace(colo)) {
	case "DME", "LED", "SVX", "OVB", "KJA", "ROV", "KZN", "UFA", "KUF":
		return true
	default:
		return false
	}
}

// ProbeWarpTraceJson performs a 4-way real media & exit quality probe directly through WARP
// (backwards-compatible wrapper without extra speed download).
func ProbeWarpTraceJson(timeoutMs int) string {
	return ProbeWarpQualityJson(timeoutMs, 0)
}

// ProbeProxyYamlJson probes a candidate proxy config (without TUN) cleanly in the background
// WITHOUT disrupting the active Android TUN or existing connections.
func ProbeProxyYamlJson(proxyYaml string, timeoutMs int, speedBytes int) string {
	if timeoutMs < 1500 {
		timeoutMs = 5500
	}
	initPlatformDNS()
	cfg, err := executor.ParseWithBytes([]byte(proxyYaml))
	if err != nil {
		out, _ := json.Marshal(map[string]any{
			"ok":          false,
			"transportOk": false,
			"grade":       0,
			"speedMbps":   0,
			"error":       "parse: " + err.Error(),
		})
		return string(out)
	}
	defer func() {
		for _, p := range cfg.Proxies {
			if p != nil {
				_ = p.Close()
			}
		}
	}()

	warpProxy := cfg.Proxies["WARP"]
	if warpProxy == nil {
		for k, p := range cfg.Proxies {
			if k != "DIRECT" && k != "REJECT" && k != "REJECT-DROP" && k != "PASS" && k != "COMPATIBLE" && p != nil {
				warpProxy = p
				break
			}
		}
	}
	if warpProxy == nil {
		return `{"ok":false,"transportOk":false,"grade":0,"speedMbps":0,"error":"no candidate proxy"}`
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	probeID := registerProbeCancel(cancel)
	defer func() {
		unregisterProbeCancel(probeID)
		cancel()
	}()

	return probeWithProxy(ctx, warpProxy, speedBytes)
}

// ProbeWarpQualityJson performs a 4-way real media & exit quality probe directly through the active WARP group,
// plus an optional real throughput sample (speedBytes, e.g. 524288 = 512KB).
// Returns grade=2 (full media + non-local exit + healthy speed), grade=1 (transport alive, partial/local/slow), grade=0 (transport dead).
func ProbeWarpQualityJson(timeoutMs int, speedBytes int) string {
	if timeoutMs < 1500 {
		timeoutMs = 5500
	}
	mu.Lock()
	isRun := running
	if isRun && tunnel.Status() != tunnel.Running {
		tunnel.OnRunning()
	}
	mu.Unlock()
	if !isRun {
		return `{"ok":false,"transportOk":false,"grade":0,"speedMbps":0,"error":"core not running"}`
	}
	proxies := tunnel.Proxies()
	warpProxy, ok := proxies["WARP"]
	if !ok || warpProxy == nil {
		return `{"ok":false,"transportOk":false,"grade":0,"speedMbps":0,"error":"no WARP group"}`
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	probeID := registerProbeCancel(cancel)
	defer func() {
		unregisterProbeCancel(probeID)
		cancel()
	}()

	return probeWithProxy(ctx, warpProxy, speedBytes)
}

func probeWithProxy(ctx context.Context, warpProxy C.Proxy, speedBytes int) string {
	started := time.Now()

	var (
		wg        sync.WaitGroup
		resMu     sync.Mutex
		traceOk   bool
		kv        = map[string]string{}
		traceMs   = 0
		ytOk      bool
		ytMs      = 0
		ytMediaOk bool
		tgOk      bool
		speedMbps = 0.0
		firstErr  string
	)

	tasks := 4
	if speedBytes > 0 {
		tasks = 5
	}
	wg.Add(tasks)

	// 1. Cloudflare WARP trace
	go func() {
		defer wg.Done()
		c, cleanup, err := dialViaWarpTLS(ctx, warpProxy, "www.cloudflare.com")
		if err != nil {
			resMu.Lock()
			if firstErr == "" {
				firstErr = err.Error()
			}
			resMu.Unlock()
			return
		}
		defer cleanup()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
		req.Header.Set("User-Agent", "PryWarp-Android/1.0")
		req.Header.Set("Connection", "close")
		if req.Write(c) != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			return
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		el := int(time.Since(started).Milliseconds())
		if el < 1 {
			el = 1
		}
		localKv := map[string]string{}
		for _, line := range strings.Split(string(bodyBytes), "\n") {
			if k, v, found := strings.Cut(strings.TrimSpace(line), "="); found {
				localKv[k] = v
			}
		}
		resMu.Lock()
		kv = localKv
		traceMs = el
		traceOk = resp.StatusCode == 200 && (localKv["warp"] == "on" || localKv["warp"] == "plus") && (localKv["colo"] != "" || localKv["ip"] != "")
		resMu.Unlock()
	}()

	// 2. YouTube generate_204 (real latency & reachability)
	go func() {
		defer wg.Done()
		st := time.Now()
		c, cleanup, err := dialViaWarpTLS(ctx, warpProxy, "www.youtube.com")
		if err != nil {
			return
		}
		defer cleanup()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/generate_204", nil)
		req.Header.Set("User-Agent", "PryWarp-Android/1.0")
		req.Header.Set("Connection", "close")
		if req.Write(c) != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode == 204 || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
			el := int(time.Since(st).Milliseconds())
			if el < 1 {
				el = 1
			}
			resMu.Lock()
			ytOk = true
			ytMs = el
			resMu.Unlock()
		}
	}()

	// 3. Real YouTube thumbnail download (~3KB) to confirm media CDN actually loads
	go func() {
		defer wg.Done()
		c, cleanup, err := dialViaWarpTLS(ctx, warpProxy, "i.ytimg.com")
		if err != nil {
			return
		}
		defer cleanup()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://i.ytimg.com/vi/dQw4w9WgXcQ/default.jpg", nil)
		req.Header.Set("User-Agent", "PryWarp-Android/1.0")
		req.Header.Set("Connection", "close")
		if req.Write(c) != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 32768))
		_ = resp.Body.Close()
		if resp.StatusCode == 200 && n > 500 {
			resMu.Lock()
			ytMediaOk = true
			resMu.Unlock()
		}
	}()

	// 4. Telegram reachability check
	go func() {
		defer wg.Done()
		c, cleanup, err := dialViaWarpTLS(ctx, warpProxy, "telegram.org")
		if err != nil {
			return
		}
		defer cleanup()
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://telegram.org/", nil)
		req.Header.Set("User-Agent", "PryWarp-Android/1.0")
		req.Header.Set("Connection", "close")
		if req.Write(c) != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			resMu.Lock()
			tgOk = true
			resMu.Unlock()
		}
	}()

	// 5. Optional lightweight throughput probe (e.g. 256KB-512KB) to verify real video-buffering speed
	if speedBytes > 0 {
		go func() {
			defer wg.Done()
			if speedBytes > 1024*1024 {
				speedBytes = 1024 * 1024
			}
			c, cleanup, err := dialViaWarpTLS(ctx, warpProxy, "speed.cloudflare.com")
			if err != nil {
				return
			}
			defer cleanup()
			url := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d&t=%d", speedBytes, time.Now().UnixNano())
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("User-Agent", "PryWarp-Android/1.0")
			req.Header.Set("Connection", "close")
			if req.Write(c) != nil {
				return
			}
			resp, err := http.ReadResponse(bufio.NewReaderSize(c, 64*1024), req)
			if err != nil {
				return
			}
			bodyStart := time.Now()
			n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(speedBytes)+65536))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 && n >= int64(speedBytes/2) {
				durSec := time.Since(bodyStart).Seconds()
				if durSec < 0.005 {
					durSec = 0.005
				}
				mbps := (float64(n) * 8.0) / (durSec * 1_000_000.0)
				resMu.Lock()
				speedMbps = mbps
				resMu.Unlock()
			}
		}()
	}

	wg.Wait()

	nodeName := ""
	if child := warpProxy.Unwrap(&C.Metadata{}, false); child != nil {
		nodeName = child.Name()
	} else {
		nodeName = warpProxy.Name()
	}

	colo := kv["colo"]
	localColo := isLocalFilteredColo(colo)
	finalMs := ytMs
	if finalMs <= 0 {
		finalMs = traceMs
	}
	if finalMs <= 0 {
		finalMs = int(time.Since(started).Milliseconds())
	}

	// Separate transport liveness (prevents watchdog false-drops) from strict Grade A YouTube quality:
	// - transportOk: transport itself is alive (trace OR YouTube+media succeeded)
	// - Grade A (grade=2): requires BOTH YouTube page (ytOk) AND media CDN (ytMediaOk) + trace + Telegram + non-local PoP + >=4 Mbps
	transportOk := traceOk || (ytOk && ytMediaOk)
	speedHealthy := speedBytes <= 0 || speedMbps >= 4.0

	grade := 0
	if traceOk && ytOk && ytMediaOk && tgOk && !localColo && speedHealthy {
		grade = 2 // Grade A: strict YouTube + media CDN + Telegram + non-local exit + healthy speed
	} else if transportOk {
		grade = 1 // Grade B: transport alive (local PoP, partial service, or lower speed)
	}

	out, _ := json.Marshal(map[string]any{
		"ok":            grade > 0,
		"transportOk":   transportOk,
		"isLocalColo":   localColo,
		"grade":         grade,
		"colo":          colo,
		"ip":            kv["ip"],
		"warp":          kv["warp"],
		"latency":       finalMs,
		"ytMs":          ytMs,
		"ytOk":          ytOk,
		"ytMediaOk":     ytMediaOk,
		"tgOk":          tgOk,
		"speedMbps":     float64(int(speedMbps*10+0.5)) / 10.0,
		"node":          nodeName,
		"tunnelRunning": tunnel.Status() == tunnel.Running,
		"error":         firstErr,
	})
	return string(out)
}

// tlsRecordFragmentConn splits the initial TLS ClientHello record cleanly across the SNI hostname
// into 2-3 valid TLS handshake records across separate TCP segments (RFC 5246/8446 compliant).
type tlsRecordFragmentConn struct {
	net.Conn
	fragmented bool
	sniHost    string
	delay      time.Duration
}

func (c *tlsRecordFragmentConn) Write(p []byte) (int, error) {
	if !c.fragmented && len(p) > 5 && p[0] == 0x16 {
		c.fragmented = true
		verMajor := p[1]
		verMinor := p[2]
		recLen := int(p[3])<<8 | int(p[4])
		if 5+recLen <= len(p) && recLen > 16 {
			payload := p[5 : 5+recLen]
			tail := p[5+recLen:]

			// Split right inside the SNI hostname (or at byte 32 if not found) -> only 2-3 clean records!
			splitPoints := []int{}
			if c.sniHost != "" {
				if idx := bytes.Index(payload, []byte(c.sniHost)); idx > 0 {
					mid := idx + len(c.sniHost)/2
					if mid > 2 && mid < len(payload)-2 {
						splitPoints = append(splitPoints, idx+2, mid)
					}
				}
			}
			if len(splitPoints) == 0 {
				splitPoints = append(splitPoints, 2, len(payload)/2)
			}

			writeRec := func(part []byte) error {
				rec := make([]byte, 5+len(part))
				rec[0] = 0x16
				rec[1] = verMajor
				rec[2] = verMinor
				rec[3] = byte(len(part) >> 8)
				rec[4] = byte(len(part) & 0xff)
				copy(rec[5:], part)
				_, err := c.Conn.Write(rec)
				return err
			}

			prev := 0
			for _, sp := range splitPoints {
				if sp > prev && sp < len(payload) {
					if err := writeRec(payload[prev:sp]); err != nil {
						return 0, err
					}
					prev = sp
					if c.delay > 0 {
						time.Sleep(c.delay)
					}
				}
			}
			if prev < len(payload) {
				if err := writeRec(payload[prev:]); err != nil {
					return 0, err
				}
			}
			if len(tail) > 0 {
				if _, err := c.Conn.Write(tail); err != nil {
					return 0, err
				}
			}
			return len(p), nil
		}
	}
	return c.Conn.Write(p)
}

type warpRegTarget struct {
	Host     string
	IP       string
	Port     string
	Fragment bool
}

func generateWarpKeypair() (string, string, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

func doWarpRegRequest(ctx context.Context, target warpRegTarget, path string, body []byte) ([]byte, error) {
	d := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(target.IP, target.Port))
	if err != nil {
		return nil, err
	}
	defer rawConn.Close()
	if tcp, ok := rawConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	}

	var transport net.Conn = rawConn
	if target.Fragment {
		transport = &tlsRecordFragmentConn{
			Conn:    rawConn,
			sniHost: target.Host,
			delay:   6 * time.Millisecond,
		}
	}

	// Restrict CurvePreferences to X25519/P256 so Go 1.27 does NOT send a ~1600-byte
	// post-quantum X25519MLKEM768 ClientHello (which mobile DPI drops on many networks).
	tlsConn := tls.Client(transport, &tls.Config{
		ServerName:       target.Host,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          warpCertPool(),
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	defer tlsConn.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+target.Host+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")
	req.Header.Set("Connection", "close")
	req.ContentLength = int64(len(body))

	if err := req.Write(tlsConn); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d (%s@%s:%s): %s", resp.StatusCode, target.Host, target.IP, target.Port, strings.TrimSpace(string(respBytes)))
	}
	return respBytes, nil
}

func raceWarpRegWave(targets []warpRegTarget, nowIso string, timeout time.Duration) (string, error) {
	type regAttempt struct {
		respBytes []byte
		privB64   string
		pubB64    string
		target    warpRegTarget
		err       error
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	results := make(chan regAttempt, len(targets))
	for _, tgt := range targets {
		go func(t warpRegTarget) {
			privB64, pubB64, kErr := generateWarpKeypair()
			if kErr != nil {
				results <- regAttempt{target: t, err: kErr}
				return
			}
			bodyBytes, _ := json.Marshal(map[string]any{
				"key":           pubB64,
				"install_id":    "",
				"fcm_token":     "",
				"tos":           nowIso,
				"model":         "Android",
				"serial_number": "",
				"locale":        "en_US",
			})
			b, rErr := doWarpRegRequest(ctx, t, "/v0a2158/reg", bodyBytes)
			results <- regAttempt{respBytes: b, privB64: privB64, pubB64: pubB64, target: t, err: rErr}
		}(tgt)
	}

	var firstRealErr error
	for i := 0; i < len(targets); i++ {
		att := <-results
		if att.err != nil {
			if firstRealErr == nil && !strings.Contains(att.err.Error(), "context canceled") {
				firstRealErr = fmt.Errorf("%s:%s (%v)", att.target.IP, att.target.Port, att.err)
			}
			continue
		}

		var parsed struct {
			ID     string `json:"id"`
			Config struct {
				ClientID string `json:"client_id"`
				Peers    []struct {
					PublicKey string `json:"public_key"`
				} `json:"peers"`
				Interface struct {
					Addresses struct {
						V4 string `json:"v4"`
						V6 string `json:"v6"`
					} `json:"addresses"`
				} `json:"interface"`
			} `json:"config"`
		}
		if uErr := json.Unmarshal(att.respBytes, &parsed); uErr != nil || len(parsed.Config.Peers) == 0 || parsed.Config.Interface.Addresses.V4 == "" {
			if firstRealErr == nil {
				firstRealErr = fmt.Errorf("invalid register response from %s:%s", att.target.IP, att.target.Port)
			}
			continue
		}

		cancel()
		reserved := []int{0, 0, 0}
		if rawCID, dErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); dErr == nil && len(rawCID) >= 3 {
			reserved = []int{int(rawCID[0]), int(rawCID[1]), int(rawCID[2])}
		}
		ip4Addr := strings.Split(parsed.Config.Interface.Addresses.V4, "/")[0]
		ip6Addr := strings.Split(parsed.Config.Interface.Addresses.V6, "/")[0]

		out, _ := json.Marshal(map[string]any{
			"ok":            true,
			"deviceId":      parsed.ID,
			"privateKey":    att.privB64,
			"publicKey":     att.pubB64,
			"peerPublicKey": parsed.Config.Peers[0].PublicKey,
			"ip4":           ip4Addr,
			"ip6":           ip6Addr,
			"reserved":      reserved,
			"createdAt":     nowIso,
			"viaIp":         att.target.Host + "@" + att.target.IP + ":" + att.target.Port,
			"fragmented":    att.target.Fragment,
		})
		return string(out), nil
	}
	return "", firstRealErr
}

// RegisterWarpAccountJson generates an X25519 WireGuard keypair and registers an anonymous
// Cloudflare WARP device in two resilient waves across 24+ official Cloudflare Anycast edges
// spanning 8 subnets, 5 HTTPS ports (443/8443/2053/2083/2087), 3 official hostnames, plus
// live DNS discovery if hardcoded edges are ever rotated or filtered.
func RegisterWarpAccountJson() string {
	nowIso := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")

	// Wave 1: 12 verified fast Cloudflare edges across 7 distinct subnets & 5 official HTTPS ports
	wave1 := []warpRegTarget{
		{Host: "api.devices.cloudflare.com", IP: "162.159.137.105", Port: "443", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "162.159.138.105", Port: "8443", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "104.18.32.7", Port: "8443", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "104.18.2.161", Port: "2053", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "104.19.222.79", Port: "8443", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "104.21.48.1", Port: "8443", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "172.64.155.209", Port: "8443", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "172.67.74.226", Port: "2087", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "188.114.96.1", Port: "8443", Fragment: true},
		{Host: "zero-trust-client.cloudflareclient.com", IP: "172.64.155.209", Port: "2083", Fragment: false},
		{Host: "zero-trust-client.cloudflareclient.com", IP: "104.18.26.120", Port: "2053", Fragment: true},
		{Host: "api.cloudflareclient.com", IP: "172.64.155.209", Port: "8443", Fragment: true},
	}

	if res, err1 := raceWarpRegWave(wave1, nowIso, 6*time.Second); res != "" {
		return res
	} else {
		// Wave 2: 12 additional backup subnets/ports + dynamic DNS IPv4 lookup for long-term resilience
		wave2 := []warpRegTarget{
			{Host: "api.devices.cloudflare.com", IP: "162.159.135.42", Port: "2053", Fragment: true},
			{Host: "api.devices.cloudflare.com", IP: "162.159.136.42", Port: "2083", Fragment: false},
			{Host: "api.devices.cloudflare.com", IP: "104.18.26.120", Port: "2083", Fragment: true},
			{Host: "api.devices.cloudflare.com", IP: "104.18.27.120", Port: "443", Fragment: true},
			{Host: "api.devices.cloudflare.com", IP: "172.64.145.41", Port: "2053", Fragment: false},
			{Host: "api.devices.cloudflare.com", IP: "172.66.3.170", Port: "2083", Fragment: true},
			{Host: "api.devices.cloudflare.com", IP: "162.159.137.105", Port: "2083", Fragment: true},
			{Host: "api.devices.cloudflare.com", IP: "104.18.32.7", Port: "443", Fragment: true},
			{Host: "zero-trust-client.cloudflareclient.com", IP: "162.159.138.105", Port: "8443", Fragment: true},
			{Host: "api.cloudflareclient.com", IP: "104.18.32.7", Port: "8443", Fragment: true},
			{Host: "api.cloudflareclient.com", IP: "162.159.143.174", Port: "443", Fragment: true},
			{Host: "api.cloudflareclient.com", IP: "172.66.3.170", Port: "8443", Fragment: false},
		}

		// Append any freshly resolved IPv4s from public DNS (future-proof if Cloudflare rotates ranges)
		dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 2*time.Second)
		seenIPs := map[string]bool{}
		for _, t := range wave1 {
			seenIPs[t.IP] = true
		}
		for _, t := range wave2 {
			seenIPs[t.IP] = true
		}
		for _, h := range []string{"api.devices.cloudflare.com", "api.cloudflareclient.com"} {
			if addrs, rErr := net.DefaultResolver.LookupIP(dnsCtx, "ip4", h); rErr == nil {
				for _, ip := range addrs {
					s := ip.String()
					if !seenIPs[s] {
						seenIPs[s] = true
						wave2 = append(wave2, warpRegTarget{Host: h, IP: s, Port: "8443", Fragment: true})
					}
				}
			}
		}
		dnsCancel()

		if res2, err2 := raceWarpRegWave(wave2, nowIso, 6*time.Second); res2 != "" {
			return res2
		} else {
			errMsg := "all Cloudflare registration endpoints timed out"
			if err1 != nil {
				errMsg = err1.Error()
			} else if err2 != nil {
				errMsg = err2.Error()
			}
			out, _ := json.Marshal(map[string]any{"ok": false, "error": errMsg})
			return string(out)
		}
	}
}
