package prywarpcore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func doWarpPatchRequest(ctx context.Context, target warpRegTarget, path string, token string, body []byte) ([]byte, error) {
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, "https://"+target.Host+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-4480")
	req.Header.Set("Authorization", "Bearer "+token)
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
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("enroll HTTP %d (%s:%s)", resp.StatusCode, target.IP, target.Port)
	}
	return b, nil
}

// RegisterMasqueAccountJson registers a fresh Cloudflare WARP device and enrolls a local
// ECDSA P-256 key for MASQUE HTTP/2 (TCP:443) Plan B fallback inside mihomo.
func RegisterMasqueAccountJson() string {
	nowIso := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	targets := []warpRegTarget{
		{Host: "api.devices.cloudflare.com", IP: "162.159.137.105", Port: "443", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "162.159.138.105", Port: "8443", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "104.18.32.7", Port: "8443", Fragment: false},
		{Host: "api.devices.cloudflare.com", IP: "104.18.2.161", Port: "2053", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "172.64.155.209", Port: "8443", Fragment: true},
		{Host: "api.devices.cloudflare.com", IP: "172.67.74.226", Port: "2087", Fragment: false},
	}

	type mqRes struct {
		out string
		err error
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	ch := make(chan mqRes, len(targets))

	for _, tgt := range targets {
		go func(t warpRegTarget) {
			_, wgPub, kErr := generateWarpKeypair()
			if kErr != nil {
				ch <- mqRes{err: kErr}
				return
			}
			regBody, _ := json.Marshal(map[string]any{
				"key": wgPub, "install_id": "", "fcm_token": "", "tos": nowIso,
				"model": "Android", "serial_number": "", "locale": "en_US",
			})
			b1, err := doWarpRegRequest(ctx, t, "/v0a4480/reg", regBody)
			if err != nil {
				ch <- mqRes{err: err}
				return
			}
			var r1 struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			}
			if json.Unmarshal(b1, &r1) != nil || r1.ID == "" || r1.Token == "" {
				ch <- mqRes{err: fmt.Errorf("invalid reg response")}
				return
			}

			ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				ch <- mqRes{err: err}
				return
			}
			privDer, err := x509.MarshalECPrivateKey(ecPriv)
			if err != nil {
				ch <- mqRes{err: err}
				return
			}
			pubDer, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
			if err != nil {
				ch <- mqRes{err: err}
				return
			}
			ecPrivB64 := base64.StdEncoding.EncodeToString(privDer)
			ecPubB64 := base64.StdEncoding.EncodeToString(pubDer)

			enrollBody, _ := json.Marshal(map[string]any{
				"key":         ecPubB64,
				"key_type":    "secp256r1",
				"tunnel_type": "masque",
			})
			b2, err := doWarpPatchRequest(ctx, t, "/v0a4480/reg/"+r1.ID, r1.Token, enrollBody)
			if err != nil {
				ch <- mqRes{err: err}
				return
			}
			var r2 struct {
				Config struct {
					Peers []struct {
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
			if json.Unmarshal(b2, &r2) != nil || len(r2.Config.Peers) == 0 || r2.Config.Interface.Addresses.V4 == "" {
				ch <- mqRes{err: fmt.Errorf("invalid masque enroll response")}
				return
			}
			peerPub := strings.TrimSpace(r2.Config.Peers[0].PublicKey)
			if blk, _ := pem.Decode([]byte(peerPub)); blk != nil {
				peerPub = base64.StdEncoding.EncodeToString(blk.Bytes)
			}
			ip4 := strings.Split(r2.Config.Interface.Addresses.V4, "/")[0]
			ip6 := strings.Split(r2.Config.Interface.Addresses.V6, "/")[0]

			out, _ := json.Marshal(map[string]any{
				"ok":            true,
				"privateKey":    ecPrivB64,
				"peerPublicKey": peerPub,
				"ip4":           ip4,
				"ip6":           ip6,
				"createdAt":     nowIso,
			})
			ch <- mqRes{out: string(out)}
		}(tgt)
	}

	var lastErr error
	for i := 0; i < len(targets); i++ {
		r := <-ch
		if r.out != "" {
			cancel()
			return r.out
		}
		if r.err != nil && lastErr == nil {
			lastErr = r.err
		}
	}
	msg := "masque enroll timeout"
	if lastErr != nil {
		msg = lastErr.Error()
	}
	out, _ := json.Marshal(map[string]any{"ok": false, "error": msg})
	return string(out)
}
