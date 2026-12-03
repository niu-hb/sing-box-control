package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const MaxBatches = 60

type Enroll struct{ Ticket string }
type Identity struct {
	ID    string
	Token string
}
type Traffic struct {
	Source, Subject, Period string
	RX, TX                  uint64
	Gap                     bool
}
type Batch struct {
	ID      string
	At      time.Time
	Traffic []Traffic
}
type Status struct {
	Hostname string
	IPs      []string

	StatsUsers                                             []string
	LastStatsAt                                            time.Time
	SampleInterval                                         int
	Name, Version, SingBox, Clash, Stats, Interface, Apply string
	Connections                                            int
	Pending                                                int
	SampledAt                                              time.Time
}
type Report struct {
	AppliedInbounds map[string]string
	MonitoringOnly  bool
	Status          Status
	Interval        int
	Applied         uint64
	Batches         []Batch
}
type User struct {
	ID          string
	Credentials map[string]string
}
type Desired struct {
	Revision uint64
	Users    []User
	Digest   string
}
type Sync struct {
	Accepted []string
	Desired  *Desired
}

func UserDigest(users []User) string {
	data, _ := json.Marshal(users)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
