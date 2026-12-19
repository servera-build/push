package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// A grant lets one installation notify one phone (ADR 0077 in servera-build/servera). The relay
// keeps the APNs token it points at and the SHA-256 of the grant, never the grant itself: a copy of
// this database cannot be used to push.

var errNoGrant = errors.New("unknown grant")

type grant struct {
	Token string
	Env   string // sandbox or production
	App   string // ios or mac: which app's topic Apple is sent the notification under
}

type store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS grants (
	hash       BLOB PRIMARY KEY,
	apns_token TEXT NOT NULL,
	env        TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	used_at    INTEGER NOT NULL,
	day        INTEGER NOT NULL DEFAULT 0,
	day_count  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS grants_used ON grants (used_at);
`

// migrations bring an older database up to the schema above; each is run once, in order, and a
// column that is already there is not an error.
var migrations = []string{
	`ALTER TABLE grants ADD COLUMN app TEXT NOT NULL DEFAULT 'ios'`,
}

func openStore(path string) (*store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; the relay's load is small
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	for _, m := range migrations {
		if _, err := db.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, err
		}
	}
	return &store{db: db}, nil
}

func hashGrant(g string) []byte {
	h := sha256.Sum256([]byte(g))
	return h[:]
}

func (s *store) create(ctx context.Context, g string, gr grant) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO grants (hash, apns_token, env, app, created_at, used_at) VALUES (?,?,?,?,?,?)`,
		hashGrant(g), gr.Token, gr.Env, gr.App, now, now)
	return err
}

func (s *store) get(ctx context.Context, g string) (grant, error) {
	var gr grant
	err := s.db.QueryRowContext(ctx, `SELECT apns_token, env, app FROM grants WHERE hash=?`, hashGrant(g)).Scan(&gr.Token, &gr.Env, &gr.App)
	if errors.Is(err, sql.ErrNoRows) {
		return gr, errNoGrant
	}
	return gr, err
}

func (s *store) update(ctx context.Context, g string, gr grant) error {
	res, err := s.db.ExecContext(ctx, `UPDATE grants SET apns_token=?, env=?, app=?, used_at=? WHERE hash=?`,
		gr.Token, gr.Env, gr.App, time.Now().Unix(), hashGrant(g))
	return affected(res, err)
}

func (s *store) delete(ctx context.Context, g string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM grants WHERE hash=?`, hashGrant(g))
	return affected(res, err)
}

// count records one push for the grant and reports whether it is still within its daily allowance.
func (s *store) count(ctx context.Context, g string, perDay int) (bool, error) {
	now := time.Now()
	day := now.Unix() / 86400
	var n int
	err := s.db.QueryRowContext(ctx, `UPDATE grants SET
		day_count = CASE WHEN day=? THEN day_count+1 ELSE 1 END, day=?, used_at=?
		WHERE hash=? RETURNING day_count`, day, day, now.Unix(), hashGrant(g)).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errNoGrant
	}
	return n <= perDay, err
}

// sweep removes grants unused for the given time: phones that were reset or thrown away.
func (s *store) sweep(ctx context.Context, unused time.Duration) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM grants WHERE used_at < ?`, time.Now().Add(-unused).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNoGrant
	}
	return nil
}
