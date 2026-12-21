package authsession

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
)

func TestIdleAbsoluteAndLegacy(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "router.db")
	db, err := database.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1800000000, 0)
	old := sha256.Sum256([]byte("legacy"))
	if _, err = db.Exec("INSERT INTO sessions VALUES(?,?)", old[:], start.Add(Lifetime).Unix()); err != nil {
		t.Fatal(err)
	}
	view, err := Manage(ctx, db, "legacy", start, nil)
	if err != nil || len(view.Sessions) != 1 || !view.Sessions[0].Current || view.Sessions[0].Seen != 0 {
		t.Fatal("legacy session lost")
	}
	set := Change{Revision: view.Revision, Action: "policy", Policy: Policy{1, 2}}
	view, err = Manage(ctx, db, "legacy", start, &set)
	if err != nil || view.Policy != set.Policy {
		t.Fatal("policy")
	}
	first, err := Create(ctx, db, start)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Create(ctx, db, start)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = database.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = Manage(ctx, db, "legacy", start, &set); !errors.Is(err, ErrConflict) {
		t.Fatal("stale policy")
	}
	check := func(token string, sec int, touch, want bool) {
		t.Helper()
		ok, err := Check(ctx, db, token, start.Add(time.Duration(sec)*time.Second), touch)
		if err != nil || ok != want {
			t.Fatalf("at %d got %t %v", sec, ok, err)
		}
	}
	check(first, 50, true, true)
	check(second, 50, false, true)
	check(second, 60, true, false)
	check(first, 100, true, true)
	check(first, 120, true, false)
	check("legacy", 121, true, true)
}
func TestSessionRevokeAndPolicyValidation(t *testing.T) {
	for _, p := range []Policy{{0, 1}, {5, 4}, {1, 721}, {-1, 15}} {
		if p.Valid() {
			t.Fatal(p)
		}
	}
	db, err := database.Open(filepath.Join(t.TempDir(), "router.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	now := time.Now()
	current, err := Create(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Create(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Manage(ctx, db, current, now, nil)
	if err != nil || len(v.Sessions) != 2 {
		t.Fatal("list")
	}
	for _, s := range v.Sessions {
		if s.Current {
			_, err = Manage(ctx, db, current, now, &Change{Action: "revoke", ID: s.ID, Revision: v.Revision})
			if !errors.Is(err, ErrConflict) {
				t.Fatal("self revoke")
			}
		}
	}
	after, err := Manage(ctx, db, current, now, &Change{Action: "others", Revision: v.Revision})
	if err != nil || len(after.Sessions) != 1 || !after.Sessions[0].Current {
		t.Fatal("others")
	}
	if ok, err := Valid(ctx, db, other, now); err != nil || ok {
		t.Fatal("revoked session active")
	}
}
