package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"sing-box-control/internal/core"
)

const (
	loginBucket      = "login"
	loginRecordLimit = 500
	// Repeated failures from one address share a record, so password guessing
	// cannot push the remaining history out.
	loginFailureMerge = time.Hour
)

type loginRecord struct {
	At, Since time.Time
	IP        string
	Success   bool
	Count     int
}

func (l loginRecord) AtLabel() string    { return l.At.UTC().Format(time.DateTime) }
func (l loginRecord) SinceLabel() string { return l.Since.UTC().Format(time.DateTime) }

// recordLogin never stores the submitted username, which may hold a mistyped password.
func (s *Server) recordLogin(r *http.Request, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.saveLogin(s.clientAddress(r), success, time.Now().UTC()); err != nil {
		log.Printf("record login: %v", err)
	}
}

func (s *Server) saveLogin(address string, success bool, now time.Time) error {
	entry := loginRecord{At: now, Since: now, IP: address, Success: success, Count: 1}
	var sql string
	if !success {
		var rows []core.Row
		query := fmt.Sprintf("SELECT key,value FROM records WHERE bucket=%s AND key>=%s AND json_extract(value,'$.Success')=0 AND json_extract(value,'$.IP')=%s ORDER BY key DESC LIMIT 1;",
			core.Quote(loginBucket), core.Quote(now.Add(-loginFailureMerge).Format(stampKey)), core.Quote(address))
		if err := s.db.Query(query, &rows); err != nil {
			return err
		}
		if len(rows) != 0 {
			var previous loginRecord
			if err := json.Unmarshal([]byte(rows[0].Value), &previous); err != nil {
				return err
			}
			entry.Since, entry.Count = previous.Since, previous.Count+1
			sql = core.Drop(loginBucket, rows[0].Key)
		}
	}
	sql += core.Put(loginBucket, now.Format(stampKey)+"/"+core.UUID(), entry)
	sql += fmt.Sprintf("DELETE FROM records WHERE bucket=%[1]s AND key NOT IN (SELECT key FROM records WHERE bucket=%[1]s ORDER BY key DESC LIMIT %[2]d);\n",
		core.Quote(loginBucket), loginRecordLimit)
	return s.db.Write(sql)
}

func (s *Server) loginRecords() ([]loginRecord, error) {
	var rows []core.Row
	if err := s.db.Query("SELECT key,value FROM records WHERE bucket="+core.Quote(loginBucket)+" ORDER BY key DESC;", &rows); err != nil {
		return nil, err
	}
	entries := make([]loginRecord, len(rows))
	for i, row := range rows {
		if err := json.Unmarshal([]byte(row.Value), &entries[i]); err != nil {
			return nil, err
		}
	}
	return entries, nil
}
