package prywarpcore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type aiDnsProviderSpec struct {
	ID          string
	Name        string
	URL         string
	FallbackURL string
	SniIPs      []string
}

var builtinAiDnsProviders = []aiDnsProviderSpec{
	{ID: "geodema", Name: "Geodema DNS", URL: "https://dns.geodema.love/dns-query"},
	{ID: "pereval", Name: "Перевал DNS", URL: "https://free.pereval.top/dns-query", FallbackURL: "https://pereval.portbuddy.tech/dns-query"},
	{ID: "magic", Name: "MagicDNS", URL: "https://dns.magicdns.ru/dns-query"},
	{ID: "zapret", Name: "Zapret DNS", URL: "https://dns.zapret.moe/dns-query"},
	{ID: "malw", Name: "MALW DNS", URL: "https://dns.malw.link/dns-query"},
	{ID: "webshift", Name: "WebShift DNS", URL: "31.31.207.68"},
	{ID: "xbox", Name: "Xbox DNS", URL: "https://xbox-dns.ru/dns-query"},
	{ID: "dns_ai", Name: "DNS-AI", URL: "https://dns.dns-ai.ru/dns-query"},
	{
		ID:   "geohide_ru",
		Name: "GeoHide (RU)",
		URL:  "sni://193.233.112.68",
		SniIPs: []string{
			"193.233.112.68",
			"193.233.112.67",
			"159.194.200.33",
			"37.230.192.51",
			"46.8.158.6",
		},
	},
	{
		ID:   "geohide_eu",
		Name: "GeoHide (EU)",
		URL:  "sni://5.175.161.40",
		SniIPs: []string{
			"5.175.161.40",
			"5.175.161.3",
			"143.20.64.192",
			"45.13.237.213",
			"31.25.239.132",
		},
	},
	{
		ID:   "geohide_us",
		Name: "GeoHide (US)",
		URL:  "sni://192.255.159.240",
		SniIPs: []string{
			"192.255.159.240",
			"192.255.159.241",
			"192.3.233.253",
			"107.175.76.134",
		},
	},
}

type aiDnsProviderResult struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Status    string `json:"status"` // "OK" | "PARTIAL" | "DEAD"
	OkCount   int    `json:"okCount"`
	Total     int    `json:"total"`
	LatencyMs int    `json:"latencyMs"`
	Detail    string `json:"detail"`
	ChatGptOk bool   `json:"chatGptOk"`
	GeminiOk  bool   `json:"geminiOk"`
	ClaudeOk  bool   `json:"claudeOk"`
}

func isSinkholeIP(ip string) bool {
	s := strings.TrimSpace(ip)
	return s == "" || s == "0.0.0.0" || s == "127.0.0.1" || s == "::" || s == "::1" ||
		strings.HasPrefix(s, "127.") || strings.HasPrefix(s, "198.18.")
}

func queryDnsA(ctx context.Context, serverSpec string, domain string) ([]string, int, error) {
	started := time.Now()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.RecursionDesired = true
	wire, err := m.Pack()
	if err != nil {
		return nil, 0, err
	}

	spec := strings.TrimSpace(serverSpec)
	if strings.HasPrefix(spec, "https://") {
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
				RootCAs:          warpCertPool(),
			},
			DialContext: protectedDialContext,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec, bytes.NewReader(wire))
		if err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("User-Agent", "PryWarp-Android/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		defer resp.Body.Close()
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if rErr != nil {
			return nil, int(time.Since(started).Milliseconds()), rErr
		}
		if resp.StatusCode != 200 {
			return nil, int(time.Since(started).Milliseconds()), fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		ans := new(dns.Msg)
		if err := ans.Unpack(body); err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		return extractValidA(ans), int(time.Since(started).Milliseconds()), nil
	}

	if strings.HasPrefix(spec, "tls://") {
		hostPort := strings.TrimPrefix(spec, "tls://")
		host := hostPort
		if !strings.Contains(hostPort, ":") {
			hostPort = hostPort + ":853"
		} else {
			if h, _, e := net.SplitHostPort(hostPort); e == nil {
				host = h
			}
		}
		raw, err := protectedDialContext(ctx, "tcp4", hostPort)
		if err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		cleanup := bindConnDeadlineAndCancel(ctx, raw)
		defer cleanup()
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName:       host,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			RootCAs:          warpCertPool(),
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		co := &dns.Conn{Conn: tlsConn}
		if err := co.WriteMsg(m); err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		ans, err := co.ReadMsg()
		if err != nil {
			return nil, int(time.Since(started).Milliseconds()), err
		}
		return extractValidA(ans), int(time.Since(started).Milliseconds()), nil
	}

	// Plain IPv4 UDP DNS
	addr := spec
	if !strings.Contains(addr, ":") {
		addr = addr + ":53"
	}
	raw, err := protectedDialContext(ctx, "udp4", addr)
	if err != nil {
		return nil, int(time.Since(started).Milliseconds()), err
	}
	cleanup := bindConnDeadlineAndCancel(ctx, raw)
	defer cleanup()
	co := &dns.Conn{Conn: raw}
	if err := co.WriteMsg(m); err != nil {
		return nil, int(time.Since(started).Milliseconds()), err
	}
	ans, err := co.ReadMsg()
	if err != nil {
		return nil, int(time.Since(started).Milliseconds()), err
	}
	return extractValidA(ans), int(time.Since(started).Milliseconds()), nil
}

func extractValidA(msg *dns.Msg) []string {
	if msg == nil {
		return nil
	}
	var out []string
	for _, rr := range msg.Answer {
		if a, ok := rr.(*dns.A); ok {
			ip := a.A.String()
			if !isSinkholeIP(ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

type aiTargetCheck struct {
	key    string
	domain string
	path   string
}

// Stage-3 HTTP targets: chosen specifically to expose real Geo-Block (403 unsupported_country /
// User location is not supported / app-unavailable) vs genuine working SmartDNS SNI-proxy!
var aiProbeTargets = []aiTargetCheck{
	{key: "chatgpt", domain: "api.openai.com", path: "/v1/models"},
	{key: "gemini", domain: "generativelanguage.googleapis.com", path: "/v1beta/models"},
	{key: "claude", domain: "claude.ai", path: "/"},
}

var aiGeoBlockMarkers = []string{
	"unsupported_country",
	"country_not_supported",
	"not available in your country",
	"not available in your region",
	"not available in your location",
	"location is not supported",
	"user location is not supported",
	"/unsupported-country",
	"/unsupported_country",
	"/app-unavailable",
	"/denied.html",
	"unavailable for legal reasons",
	"eais.rkn.gov.ru",
	"zapret.gov.ru",
	"warning.rt.ru",
	"доступ ограничен",
	"our systems have detected unusual traffic",
	"/sorry/index",
}

// verifyAiHttpOverIP performs full Stage 2 (TCP+TLS SNI) + Stage 3 (real HTTP GET + geo-block detection).
// Unlike TLS-only checks, this catches direct/non-proxied Russian IPs and dead SmartDNS proxies that return
// HTTP 403 unsupported_country_region_territory or "User location is not supported".
func verifyAiHttpOverIP(ctx context.Context, ip string, tc aiTargetCheck) (int, bool, string) {
	started := time.Now()
	raw, err := protectedDialContext(ctx, "tcp4", net.JoinHostPort(ip, "443"))
	if err != nil {
		return int(time.Since(started).Milliseconds()), false, "TCP timeout"
	}
	cleanup := bindConnDeadlineAndCancel(ctx, raw)
	defer cleanup()

	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:       tc.domain,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          warpCertPool(),
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return int(time.Since(started).Milliseconds()), false, "TLS error"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+tc.domain+tc.path, nil)
	if err != nil {
		return int(time.Since(started).Milliseconds()), false, "HTTP req error"
	}
	req.Host = tc.domain
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
	req.Header.Set("Accept", "application/json,text/html,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Connection", "close")

	if err := req.Write(tlsConn); err != nil {
		return int(time.Since(started).Milliseconds()), false, "HTTP write error"
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return int(time.Since(started).Milliseconds()), false, "HTTP read error"
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	elapsed := int(time.Since(started).Milliseconds())

	lowerBody := strings.ToLower(string(bodyBytes))
	lowerLoc := strings.ToLower(resp.Header.Get("Location"))
	combined := lowerLoc + "\n" + lowerBody

	if resp.StatusCode == 451 {
		return elapsed, false, "geo-block (451)"
	}
	for _, marker := range aiGeoBlockMarkers {
		if strings.Contains(combined, marker) {
			return elapsed, false, fmt.Sprintf("geo-block (%d)", resp.StatusCode)
		}
	}

	switch tc.key {
	case "chatgpt":
		// api.openai.com/v1/models returns 401 ("You didn't provide an API key") when UNBLOCKED,
		// and 403 ("unsupported_country_region_territory") when geo-blocked!
		if resp.StatusCode == 401 || resp.StatusCode == 200 {
			return elapsed, true, ""
		}
		return elapsed, false, fmt.Sprintf("GPT HTTP %d", resp.StatusCode)

	case "gemini":
		// generativelanguage.googleapis.com/v1beta/models returns 403 "unregistered callers" /
		// 400 "API key not valid" when UNBLOCKED, and 400 "User location is not supported" when geo-blocked!
		if resp.StatusCode == 200 {
			return elapsed, true, ""
		}
		if (resp.StatusCode == 403 || resp.StatusCode == 400 || resp.StatusCode == 401) &&
			(strings.Contains(lowerBody, "unregistered callers") ||
				strings.Contains(lowerBody, "api_key_invalid") ||
				strings.Contains(lowerBody, "api key") ||
				strings.Contains(lowerBody, "permission_denied") ||
				strings.Contains(lowerBody, "permission denied")) {
			return elapsed, true, ""
		}
		return elapsed, false, fmt.Sprintf("Gemini HTTP %d", resp.StatusCode)

	case "claude":
		// claude.ai returns 200 or clean redirect (301/302/307/308 without /app-unavailable) when reachable.
		// Cloudflare challenge (cf-mitigated: challenge) on 403 means IP reached Cloudflare edge without geo-block,
		// but we reject plain 403 without challenge or geo-blocked redirects.
		if resp.StatusCode == 200 || (resp.StatusCode >= 301 && resp.StatusCode <= 308) {
			return elapsed, true, ""
		}
		if resp.StatusCode == 403 && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")), "challenge") {
			return elapsed, true, ""
		}
		return elapsed, false, fmt.Sprintf("Claude HTTP %d", resp.StatusCode)

	default:
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return elapsed, true, ""
		}
		return elapsed, false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
}

func finalizeAiDnsResult(res *aiDnsProviderResult, latSum, latCount int, firstErr string) {
	if latCount > 0 {
		res.LatencyMs = latSum / latCount
	}
	tags := make([]string, 0, 3)
	if res.ChatGptOk {
		tags = append(tags, "GPT")
	}
	if res.GeminiOk {
		tags = append(tags, "Gem")
	}
	if res.ClaudeOk {
		tags = append(tags, "Cld")
	}
	tagStr := strings.Join(tags, "·")

	switch {
	case res.OkCount >= 2 && res.ChatGptOk:
		res.Status = "OK"
		res.Detail = fmt.Sprintf("%s · %d мс", tagStr, res.LatencyMs)
	case res.OkCount >= 1:
		res.Status = "PARTIAL"
		res.Detail = fmt.Sprintf("%s · %d мс", tagStr, res.LatencyMs)
	default:
		res.Status = "DEAD"
		if firstErr != "" {
			if len(firstErr) > 42 {
				firstErr = firstErr[:42]
			}
			res.Detail = firstErr
		} else {
			res.Detail = "не отвечает"
		}
	}
}

func probeSniIP(parentCtx context.Context, id, name, ip string) aiDnsProviderResult {
	res := aiDnsProviderResult{
		ID:    id,
		Name:  name,
		URL:   "sni://" + ip,
		Total: len(aiProbeTargets),
	}
	var (
		wg       sync.WaitGroup
		muLocal  sync.Mutex
		latSum   int
		latCount int
		firstErr string
	)
	wg.Add(len(aiProbeTargets))
	for _, tgt := range aiProbeTargets {
		go func(tc aiTargetCheck) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(parentCtx, 3200*time.Millisecond)
			defer cancel()
			ms, ok, errReason := verifyAiHttpOverIP(cctx, ip, tc)
			if !ok {
				muLocal.Lock()
				if firstErr == "" && errReason != "" {
					firstErr = errReason
				}
				muLocal.Unlock()
				return
			}
			muLocal.Lock()
			res.OkCount++
			latSum += ms
			latCount++
			switch tc.key {
			case "chatgpt":
				res.ChatGptOk = true
			case "gemini":
				res.GeminiOk = true
			case "claude":
				res.ClaudeOk = true
			}
			muLocal.Unlock()
		}(tgt)
	}
	wg.Wait()
	finalizeAiDnsResult(&res, latSum, latCount, firstErr)
	return res
}

func probeSniPoolProvider(parentCtx context.Context, spec aiDnsProviderSpec) aiDnsProviderResult {
	ips := spec.SniIPs
	if len(ips) == 0 && strings.HasPrefix(strings.ToLower(spec.URL), "sni://") {
		rawIP := strings.TrimSpace(spec.URL[6:])
		if rawIP != "" {
			ips = []string{rawIP}
		}
	}
	if len(ips) == 0 {
		return aiDnsProviderResult{
			ID:     spec.ID,
			Name:   spec.Name,
			URL:    spec.URL,
			Total:  len(aiProbeTargets),
			Status: "DEAD",
			Detail: "нет IP",
		}
	}
	results := make([]aiDnsProviderResult, len(ips))
	var wg sync.WaitGroup
	wg.Add(len(ips))
	for i, ip := range ips {
		go func(idx int, candidateIP string) {
			defer wg.Done()
			results[idx] = probeSniIP(parentCtx, spec.ID, spec.Name, candidateIP)
		}(i, ip)
	}
	wg.Wait()

	best := results[0]
	for _, cand := range results[1:] {
		if cand.OkCount > best.OkCount || (cand.OkCount == best.OkCount && cand.OkCount > 0 && cand.LatencyMs < best.LatencyMs) {
			best = cand
		}
	}
	return best
}

func probeDnsUrlOnce(parentCtx context.Context, id, name, serverURL string) aiDnsProviderResult {
	res := aiDnsProviderResult{
		ID:    id,
		Name:  name,
		URL:   serverURL,
		Total: len(aiProbeTargets),
	}

	var (
		wg       sync.WaitGroup
		muLocal  sync.Mutex
		latSum   int
		latCount int
		firstErr string
	)
	wg.Add(len(aiProbeTargets))
	for _, tgt := range aiProbeTargets {
		go func(tc aiTargetCheck) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(parentCtx, 3800*time.Millisecond)
			defer cancel()
			ips, dnsMs, err := queryDnsA(cctx, serverURL, tc.domain)
			if err != nil || len(ips) == 0 {
				muLocal.Lock()
				if firstErr == "" {
					if err != nil {
						firstErr = err.Error()
					} else {
						firstErr = "empty/sinkhole"
					}
				}
				muLocal.Unlock()
				return
			}
			httpMs, ok, errReason := verifyAiHttpOverIP(cctx, ips[0], tc)
			if !ok {
				muLocal.Lock()
				if firstErr == "" {
					if errReason != "" {
						firstErr = errReason
					} else {
						firstErr = "HTTP error"
					}
				}
				muLocal.Unlock()
				return
			}
			muLocal.Lock()
			res.OkCount++
			latSum += dnsMs + httpMs
			latCount++
			switch tc.key {
			case "chatgpt":
				res.ChatGptOk = true
			case "gemini":
				res.GeminiOk = true
			case "claude":
				res.ClaudeOk = true
			}
			muLocal.Unlock()
		}(tgt)
	}
	wg.Wait()

	finalizeAiDnsResult(&res, latSum, latCount, firstErr)
	return res
}

func probeSingleAiDnsProvider(parentCtx context.Context, spec aiDnsProviderSpec) aiDnsProviderResult {
	if len(spec.SniIPs) > 0 || strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec.URL)), "sni://") {
		return probeSniPoolProvider(parentCtx, spec)
	}
	primary := probeDnsUrlOnce(parentCtx, spec.ID, spec.Name, spec.URL)
	if primary.OkCount >= 2 || strings.TrimSpace(spec.FallbackURL) == "" {
		return primary
	}
	fallback := probeDnsUrlOnce(parentCtx, spec.ID, spec.Name, spec.FallbackURL)
	if fallback.OkCount > primary.OkCount || (fallback.OkCount == primary.OkCount && fallback.OkCount > 0 && fallback.LatencyMs < primary.LatencyMs) {
		return fallback
	}
	return primary
}

// ProbeAiDnsJson performs a parallel 3-stage verification (DoH/DoT/UDP resolve -> sinkhole filter
// -> TLS SNI verification on ChatGPT, Gemini, Claude, plus GeoHide SNI-proxy pools) across all
// built-in SmartDNS providers (plus an optional custom server) and ranks them best-first for AUTO selection.
func ProbeAiDnsJson(customServer string, timeoutMs int) string {
	if timeoutMs < 2500 {
		timeoutMs = 6500
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	specs := make([]aiDnsProviderSpec, 0, len(builtinAiDnsProviders)+1)
	specs = append(specs, builtinAiDnsProviders...)
	trimmedCustom := strings.TrimSpace(customServer)
	if trimmedCustom != "" {
		specs = append(specs, aiDnsProviderSpec{
			ID:   "custom",
			Name: "Свой DNS",
			URL:  trimmedCustom,
		})
	}

	results := make([]aiDnsProviderResult, len(specs))
	var wg sync.WaitGroup
	wg.Add(len(specs))
	for i, sp := range specs {
		go func(idx int, s aiDnsProviderSpec) {
			defer wg.Done()
			results[idx] = probeSingleAiDnsProvider(ctx, s)
		}(i, sp)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		// Prioritize providers where ChatGPT actually passes Stage-3 HTTP without geo-block,
		// then total passing AI services, then lowest latency.
		if results[i].ChatGptOk != results[j].ChatGptOk {
			return results[i].ChatGptOk
		}
		if results[i].OkCount != results[j].OkCount {
			return results[i].OkCount > results[j].OkCount
		}
		li, lj := results[i].LatencyMs, results[j].LatencyMs
		if li == 0 {
			li = 99999
		}
		if lj == 0 {
			lj = 99999
		}
		return li < lj
	})

	bestID := ""
	bestURL := ""
	if len(results) > 0 && results[0].OkCount > 0 {
		bestID = results[0].ID
		bestURL = results[0].URL
	}

	out, _ := json.Marshal(map[string]any{
		"ok":        bestID != "",
		"bestId":    bestID,
		"bestUrl":   bestURL,
		"providers": results,
	})
	return string(out)
}
