package core

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	TrafficHistoryDays = 365
	TrafficHourLayout  = "2006-01-02T15"

	maxSQLiteErrorBytes = 200
)

// ErrStore marks database failures, whose details belong in the log only.
var ErrStore = errors.New("sqlite operation failed")

// Store runs SQLite with statement batches on stdin. Data and paths never enter a shell.
type Store struct {
	Path            string
	Binary          string
	SnapshotAccount string
	// SnapshotPrune removes data from a finished snapshot without touching the live database.
	SnapshotPrune string
}
type Row struct {
	Key   string
	Value string
}

func StateStore(dir, binary string) Store {
	s := Store{Path: filepath.Join(dir, "control.db"), Binary: binary}
	if binary == "" {
		s.Binary = "sqlite3"
	}
	return s
}

// Existing returns the state database without creating it or changing its schema.
// It reports false when the service has not stored anything yet.
func Existing(dir, binary string) (Store, bool, error) {
	s := StateStore(dir, binary)
	info, err := os.Stat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	return s, info.Size() > 0, nil
}

func Open(dir, binary string) (Store, error) {
	s := StateStore(dir, binary)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return s, err
	}
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return s, err
	}
	if err = f.Close(); err != nil {
		return s, err
	}
	err = s.Write(`CREATE TABLE IF NOT EXISTS records (bucket TEXT NOT NULL,key TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(bucket,key));
CREATE TABLE IF NOT EXISTS traffic_daily (subject TEXT NOT NULL,source TEXT NOT NULL,day TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,PRIMARY KEY(subject,source,day));
CREATE TABLE IF NOT EXISTS user_traffic_daily (node TEXT NOT NULL,user_id TEXT NOT NULL,day TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,PRIMARY KEY(node,user_id,day));
CREATE TABLE IF NOT EXISTS proxy_traffic_daily (node TEXT NOT NULL,day TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,PRIMARY KEY(node,day));
CREATE TABLE IF NOT EXISTS user_traffic_hourly (user_id TEXT NOT NULL,hour TEXT NOT NULL,rx INTEGER NOT NULL,tx INTEGER NOT NULL,PRIMARY KEY(user_id,hour));
CREATE INDEX IF NOT EXISTS user_traffic_hourly_by_hour ON user_traffic_hourly(hour);
CREATE TABLE IF NOT EXISTS user_quota_periods (
 user_id TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER, mode TEXT NOT NULL,
 quota TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','active','ended')),
 rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0, exceeded_at INTEGER,
 PRIMARY KEY(user_id,start_at), CHECK(end_at IS NULL OR end_at>start_at)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS user_quota_active ON user_quota_periods(user_id) WHERE state='active';
CREATE TABLE IF NOT EXISTS user_quota_gaps (
 user_id TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL,
 PRIMARY KEY(user_id,start_at), CHECK(end_at>start_at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS node_traffic_hourly (
 node TEXT NOT NULL, source TEXT NOT NULL, subject TEXT NOT NULL, hour TEXT NOT NULL,
 rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(node,source,subject,hour)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS node_traffic_hourly_by_hour ON node_traffic_hourly(hour);
CREATE TABLE IF NOT EXISTS net_traffic_snapshots (
 node TEXT NOT NULL, period TEXT NOT NULL, observed_at TEXT NOT NULL,
 rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(node,period)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS net_traffic_snapshots_by_period ON net_traffic_snapshots(period);
DROP TABLE IF EXISTS traffic_gaps_daily;
DROP TABLE IF EXISTS net_latest;
DROP TABLE IF EXISTS user_quota_traffic;
DELETE FROM records WHERE bucket='settings' AND key IN ('hourly-traffic-v1','node-hours-v1','traffic-gaps-v1',
 'quota-traffic-v1','proxy-traffic-v1','rolling-monthly-quota-v1','public-probe');
DELETE FROM records WHERE bucket='local' AND key='local-hours-v1';
DELETE FROM records WHERE bucket IN ('user-policy','rules','version-label');`)
	return s, err
}

func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (s Store) run(sql string, options ...string) ([]byte, error) {
	return s.runAs("", sql, options...)
}

func (s Store) runAs(account, sql string, options ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append([]string{"-batch", "-bail", "-init", os.DevNull}, options...)
	args = append(args, s.Path)
	binary := s.Binary
	if account != "" {
		args = append([]string{"-u", account, "--", binary}, args...)
		binary = "/usr/sbin/runuser"
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader(".timeout 5000\nPRAGMA foreign_keys=ON;\nPRAGMA synchronous=FULL;\n" + sql + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrStore, ctx.Err())
		}
		return nil, fmt.Errorf("%w: %w: %s", ErrStore, err, sqliteFailure(stderr.String()))
	}
	return out, nil
}

// sqliteFailure keeps only the first line. The following lines can quote the
// failing statement, which may carry credentials.
func sqliteFailure(stderr string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(stderr), "\n")
	line = strings.TrimSpace(line)
	return cmp.Or(line[:min(len(line), maxSQLiteErrorBytes)], "no error output")
}

func (s Store) Write(sql string) error {
	_, err := s.run("BEGIN IMMEDIATE;\n" + sql + "\nCOMMIT;")
	return err
}

func Put(bucket, key string, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return "INSERT OR REPLACE INTO records VALUES (" + Quote(bucket) + "," + Quote(key) + "," + Quote(string(b)) + ");\n"
}

func Drop(bucket, key string) string {
	return "DELETE FROM records WHERE bucket=" + Quote(bucket) + " AND key=" + Quote(key) + ";\n"
}

func (s Store) Query(sql string, out any) error {
	b, err := s.run(sql, "-json")
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return err
	}
	return json.Unmarshal(b, out)
}

func (s Store) Rows(bucket string, limit int) ([]Row, error) {
	q := "SELECT key,value FROM records WHERE bucket=" + Quote(bucket) + " ORDER BY key"
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	b, err := s.run(q+";", "-json")
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return nil, err
	}
	var rows []Row
	err = json.Unmarshal(b, &rows)
	return rows, err
}

func (s Store) Get(bucket, key string, v any) (bool, error) {
	b, err := s.run("SELECT key,value FROM records WHERE bucket="+Quote(bucket)+" AND key="+Quote(key)+";", "-json")
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return false, err
	}
	var rows []Row
	if err = json.Unmarshal(b, &rows); err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(rows[0].Value), v)
}

func (s Store) Snapshot(path string) error {
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("snapshot target must not exist")
	}
	_, err := s.runAs(s.SnapshotAccount, "VACUUM INTO "+Quote(path)+";", "-readonly")
	if err != nil || s.SnapshotPrune == "" {
		return err
	}
	snapshot := Store{Path: path, Binary: s.Binary}
	_, err = snapshot.runAs(s.SnapshotAccount, s.SnapshotPrune+"\nVACUUM;")
	return err
}
