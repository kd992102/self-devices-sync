package pairing

import (
	"errors"
	"testing"
	"time"
)

func TestPairingSingleUseAndNormalization(t *testing.T) {
	mgr := NewManager()
	ticket, err := mgr.Create("My iPhone", 3*time.Minute)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if len(ticket.Code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", ticket.Code)
	}

	// Claim with space separator should succeed once
	formatted := ticket.Code[:3] + " " + ticket.Code[3:]
	claimed, err := mgr.Claim(formatted)
	if err != nil {
		t.Fatalf("Claim failed: %v", err)
	}
	if claimed.Label != "My iPhone" {
		t.Fatalf("unexpected label: %q", claimed.Label)
	}

	// Second claim must fail (single-use)
	if _, err := mgr.Claim(ticket.Code); !errors.Is(err, ErrInvalidOrExpired) {
		t.Fatalf("expected ErrInvalidOrExpired on reuse, got %v", err)
	}
}

func TestPairingExpirationAndBruteForceSelfDestruct(t *testing.T) {
	now := time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC)
	mgr := NewManager()
	mgr.nowFn = func() time.Time { return now }

	t1, err := mgr.Create("Laptop", 3*time.Minute)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 5 wrong guesses should invalidate active ticket
	for i := 0; i < MaxFailedGuesses; i++ {
		wrong := "000000"
		if t1.Code == wrong {
			wrong = "999999"
		}
		if _, err := mgr.Claim(wrong); !errors.Is(err, ErrInvalidOrExpired) {
			t.Fatalf("wrong guess %d expected error, got %v", i, err)
		}
	}
	if _, err := mgr.Claim(t1.Code); !errors.Is(err, ErrInvalidOrExpired) {
		t.Fatalf("expected ticket burned after %d wrong guesses, got %v", MaxFailedGuesses, err)
	}

	// TTL expiration
	t2, err := mgr.Create("Android", 3*time.Minute)
	if err != nil {
		t.Fatalf("Create t2: %v", err)
	}
	now = now.Add(4 * time.Minute)
	if _, err := mgr.Claim(t2.Code); !errors.Is(err, ErrInvalidOrExpired) {
		t.Fatalf("expected expired error, got %v", err)
	}
}
