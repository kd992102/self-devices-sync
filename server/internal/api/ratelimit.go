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

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return xff
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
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
