package pairing

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidOrExpired = errors.New("pairing code is invalid, expired, or already used")
)

const (
	DefaultTTL        = 3 * time.Minute
	MaxFailedGuesses  = 5
	MaxActiveTickets  = 10
)

type Ticket struct {
	Code      string    `json:"code"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	failures  int
}

// Manager holds ephemeral 6-digit one-time pairing codes in memory.
// Codes expire quickly, burn immediately upon first claim, and self-destruct after repeated wrong guesses.
type Manager struct {
	mu      sync.Mutex
	tickets map[string]*Ticket
	nowFn   func() time.Time
}

func NewManager() *Manager {
	return &Manager{
		tickets: make(map[string]*Ticket),
		nowFn:   time.Now,
	}
}

func generateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate random code: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func NormalizeCode(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (m *Manager) pruneLocked(now time.Time) {
	for code, t := range m.tickets {
		if !now.Before(t.ExpiresAt) || t.failures >= MaxFailedGuesses {
			delete(m.tickets, code)
		}
	}
}

func (m *Manager) Create(label string, ttl time.Duration) (*Ticket, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	label = strings.TrimSpace(label)
	if len(label) > 64 {
		label = label[:64]
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().UTC()
	m.pruneLocked(now)

	// Evict oldest ticket if active limit reached
	if len(m.tickets) >= MaxActiveTickets {
		var oldestCode string
		var oldestTime time.Time
		for code, t := range m.tickets {
			if oldestCode == "" || t.CreatedAt.Before(oldestTime) {
				oldestCode = code
				oldestTime = t.CreatedAt
			}
		}
		if oldestCode != "" {
			delete(m.tickets, oldestCode)
		}
	}

	var code string
	for tries := 0; tries < 10; tries++ {
		c, err := generateSixDigitCode()
		if err != nil {
			return nil, err
		}
		if _, exists := m.tickets[c]; !exists {
			code = c
			break
		}
	}
	if code == "" {
		return nil, errors.New("failed to allocate unique pairing code")
	}

	t := &Ticket{
		Code:      code,
		Label:     label,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	m.tickets[code] = t
	cp := *t
	return &cp, nil
}

// Claim verifies a 6-digit pairing code and burns it immediately on success.
// Any failed guess increments failure counters on active codes so brute-forcing invalidates them after MaxFailedGuesses.
func (m *Manager) Claim(rawCode string) (*Ticket, error) {
	code := NormalizeCode(rawCode)
	if len(code) != 6 {
		m.recordWrongGuess()
		return nil, ErrInvalidOrExpired
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().UTC()
	m.pruneLocked(now)

	var matchedKey string
	for k := range m.tickets {
		if subtle.ConstantTimeCompare([]byte(k), []byte(code)) == 1 {
			matchedKey = k
		}
	}

	if matchedKey == "" {
		for k, t := range m.tickets {
			t.failures++
			if t.failures >= MaxFailedGuesses {
				delete(m.tickets, k)
			}
		}
		return nil, ErrInvalidOrExpired
	}

	t := m.tickets[matchedKey]
	delete(m.tickets, matchedKey)
	cp := *t
	return &cp, nil
}

func (m *Manager) recordWrongGuess() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn().UTC()
	m.pruneLocked(now)
	for k, t := range m.tickets {
		t.failures++
		if t.failures >= MaxFailedGuesses {
			delete(m.tickets, k)
		}
	}
}
