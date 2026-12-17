package prywarpcore

import (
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
	ID   string
	Name string
	URL  string
}

var builtinAiDnsProviders = []aiDnsProviderSpec{
	{ID: "comss", Name: "Comss DNS", URL: "https://dns.comss.one/dns-query"},
	{ID: "zapret", Name: "Zapret DNS", URL: "https://dns.zapret.moe/dns-query"},
	{ID: "malw", Name: "MALW DNS", URL: "https://dns.malw.link/dns-query"},
	{ID: "xbox", Name: "Xbox DNS", URL: "https://xbox-dns.ru/dns-query"},
	{ID: "dns_ai", Name: "DNS-AI", URL: "https://dns.dns-ai.ru/dns-query"},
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

func verifyAiTlsIP(ctx context.Context, ip string, host string) (int, bool) {
	started := time.Now()
	raw, err := protectedDialContext(ctx, "tcp4", net.JoinHostPort(ip, "443"))
	if err != nil {
		return int(time.Since(started).Milliseconds()), false
	}
	cleanup := bindConnDeadlineAndCancel(ctx, raw)
	defer cleanup()

	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          warpCertPool(),
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return int(time.Since(started).Milliseconds()), false
	}
	return int(time.Since(started).Milliseconds()), true
}

func probeSingleAiDnsProvider(parentCtx context.Context, spec aiDnsProviderSpec) aiDnsProviderResult {
	type targetCheck struct {
		key    string
		domain string
	}
	targets := []targetCheck{
		{key: "chatgpt", domain: "chatgpt.com"},
		{key: "gemini", domain: "gemini.google.com"},
		{key: "claude", domain: "claude.ai"},
	}

	res := aiDnsProviderResult{
		ID:    spec.ID,
		Name:  spec.Name,
		URL:   spec.URL,
		Total: len(targets),
	}

	var (
		wg       sync.WaitGroup
		muLocal  sync.Mutex
		latSum   int
		latCount int
		firstErr string
	)
	wg.Add(len(targets))
	for _, tgt := range targets {
		go func(tc targetCheck) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(parentCtx, 3800*time.Millisecond)
			defer cancel()
			ips, dnsMs, err := queryDnsA(cctx, spec.URL, tc.domain)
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
			tlsMs, ok := verifyAiTlsIP(cctx, ips[0], tc.domain)
			if !ok {
				muLocal.Lock()
				if firstErr == "" {
					firstErr = "TLS timeout"
				}
				muLocal.Unlock()
				return
			}
			muLocal.Lock()
			res.OkCount++
			latSum += dnsMs + tlsMs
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

	if latCount > 0 {
		res.LatencyMs = latSum / latCount
	}
	switch {
	case res.OkCount >= 2:
		res.Status = "OK"
		res.Detail = fmt.Sprintf("%d/%d AI · %d мс", res.OkCount, res.Total, res.LatencyMs)
	case res.OkCount == 1:
		res.Status = "PARTIAL"
		res.Detail = fmt.Sprintf("1/%d AI · %d мс", res.Total, res.LatencyMs)
	default:
		res.Status = "DEAD"
		if firstErr != "" {
			if len(firstErr) > 48 {
				firstErr = firstErr[:48]
			}
			res.Detail = firstErr
		} else {
			res.Detail = "не отвечает"
		}
	}
	return res
}

// ProbeAiDnsJson performs a parallel 3-stage verification (DoH/DoT/UDP resolve -> sinkhole filter
// -> TLS SNI verification on ChatGPT, Gemini, Claude) across all built-in SmartDNS providers
// (plus an optional custom server) and ranks them best-first for AUTO selection.
func ProbeAiDnsJson(customServer string, timeoutMs int) string {
	if timeoutMs < 2500 {
		timeoutMs = 5500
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
