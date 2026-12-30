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
	DefaultTTL       = 3 * time.Minute
	MaxFailedGuesses = 5
	MaxActiveTickets = 20
	DefaultOwnerID   = "default"
	// Unambiguous uppercase alphabet (omits 0, O, 1, I, L) for high-entropy 8-char codes (~40 bits)
	alphaAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
)

type Ticket struct {
	Code        string    `json:"code"`
	OwnerUserID string    `json:"owner_user_id"`
	Label       string    `json:"label"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	failures    int
}

// Manager holds ephemeral one-time pairing codes in memory.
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

func generateEightCharCode() (string, error) {
	var b strings.Builder
	b.Grow(8)
	max := big.NewInt(int64(len(alphaAlphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate random code: %w", err)
		}
		b.WriteByte(alphaAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// FormatCode formats a 6-digit code as "123 456" or an 8-char code as "ABCD-EFGH".
func FormatCode(code string) string {
	if len(code) == 8 {
		return code[:4] + "-" + code[4:]
	}
	if len(code) == 6 {
		return code[:3] + " " + code[3:]
	}
	return code
}

func NormalizeCode(raw string) string {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range upper {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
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
	return m.CreateForUser(DefaultOwnerID, label, ttl, false)
}

func (m *Manager) CreateForUser(ownerUserID, label string, ttl time.Duration, highEntropy bool) (*Ticket, error) {
	if strings.TrimSpace(ownerUserID) == "" {
		ownerUserID = DefaultOwnerID
	}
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
		var c string
		var err error
		if highEntropy {
			c, err = generateEightCharCode()
		} else {
			c, err = generateSixDigitCode()
		}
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
		Code:        code,
		OwnerUserID: ownerUserID,
		Label:       label,
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	m.tickets[code] = t
	cp := *t
	return &cp, nil
}

// Claim verifies a pairing code (6-digit or 8-char alphanumeric) and burns it immediately on success.
// Any failed guess increments failure counters on active codes so brute-forcing invalidates them after MaxFailedGuesses.
func (m *Manager) Claim(rawCode string) (*Ticket, error) {
	code := NormalizeCode(rawCode)
	if len(code) != 6 && len(code) != 8 {
		m.recordWrongGuess()
		return nil, ErrInvalidOrExpired
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().UTC()
	m.pruneLocked(now)

	var matchedKey string
	for k := range m.tickets {
		if len(k) == len(code) && subtle.ConstantTimeCompare([]byte(k), []byte(code)) == 1 {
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
