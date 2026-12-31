package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// authFailureLimiter tracks failed authentication attempts per client IP
// to mitigate brute-force token guessing when exposed behind a public reverse proxy.
type authFailureLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	entries     map[string][]time.Time
}

func newAuthFailureLimiter(maxFailures int, window time.Duration) *authFailureLimiter {
	return &authFailureLimiter{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string][]time.Time),
	}
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

// resolveClientIP returns the rate-limiting client IP based on deployment mode:
//   - cloudflare-access: trusts CF-Connecting-IP (set by Cloudflare edge), falling back to RemoteAddr.
//   - token mode with trustProxy=true: uses the rightmost X-Forwarded-For entry (proxy-appended), then X-Real-IP, then RemoteAddr.
//   - token mode with trustProxy=false (default): ignores forwarding headers and uses RemoteAddr directly.
func resolveClientIP(r *http.Request, cloudflareMode bool, trustProxy bool) string {
	if cloudflareMode {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			return cfIP
		}
		return remoteHost(r.RemoteAddr)
	}
	if trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if ip := strings.TrimSpace(parts[i]); ip != "" {
					return ip
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	return remoteHost(r.RemoteAddr)
}

func (l *authFailureLimiter) isBlocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.pruneLocked(ip, now)
	return len(kept) >= l.maxFailures
}

func (l *authFailureLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := append(l.pruneLocked(ip, now), now)
	l.entries[ip] = kept
	// Prevent unbounded map growth under distributed scanning
	if len(l.entries) > 4096 {
		cutoff := now.Add(-l.window)
		for k, times := range l.entries {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(l.entries, k)
			}
		}
	}
}

func (l *authFailureLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func (l *authFailureLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	orig := l.entries[ip]
	if len(orig) == 0 {
		return nil
	}
	kept := orig[:0]
	for _, ts := range orig {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.entries, ip)
		return nil
	}
	l.entries[ip] = kept
	return kept
}
