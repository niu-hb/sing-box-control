package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	MaxBatches          = 60
	MaxUsers            = 3000
	MaxTraffic          = MaxUsers + 200
	ControlTimeout      = time.Hour
	CoreCounterPageSize = 256
)

type Enroll struct{ Ticket string }
type Identity struct {
	ID    string
	Token string
}
type Traffic struct {
	Source, Subject, Period string
	RX, TX                  uint64
	Gap                     bool
	Cycle                   int64 `json:",omitempty"`
}
type Batch struct {
	ID      string
	At      time.Time
	Traffic []Traffic
}
type Status struct {
	Hostname string
	IPs      []string

	StatsUsers                                      []string
	LastStatsAt                                     time.Time
	SampleInterval                                  int
	Name, Version, SingBox, Stats, Interface, Apply string
	Clash                                           string `json:",omitempty"` // Accepted from older Agents during upgrades.
	CoreVersion                                     string
	CorePorts                                       map[string]uint16
	Connections                                     int
	Pending                                         int
	OldestUnsent                                    time.Time `json:",omitzero"`
	PendingExact                                    bool      `json:",omitempty"`
	SampledAt                                       time.Time
}
type Report struct {
	CoreRunning     bool
	CoreStopped     bool
	AppliedInbounds map[string]string
	Status          Status
	Interval        int
	Applied         uint64
	Batches         []Batch
}

const AuthorizationStatusHeader = "SBC-Authorization-Status"

type AuthorizationStatus struct {
	AppliedDigest       string               `json:",omitempty"`
	LastAppliedAt       time.Time            `json:",omitzero"`
	FailedRevision      uint64               `json:",omitempty"`
	ConsecutiveFailures uint64               `json:",omitempty"`
	FailureReason       AuthorizationFailure `json:",omitempty"`
}

type AuthorizationFailure string

const (
	AuthorizationInvalidSnapshot     AuthorizationFailure = "invalid_snapshot"
	AuthorizationRevisionConflict    AuthorizationFailure = "revision_conflict"
	AuthorizationDigestMismatch      AuthorizationFailure = "digest_mismatch"
	AuthorizationTooManyUsers        AuthorizationFailure = "too_many_users"
	AuthorizationInvalidUser         AuthorizationFailure = "invalid_user"
	AuthorizationInvalidCredential   AuthorizationFailure = "invalid_credential"
	AuthorizationDuplicateCredential AuthorizationFailure = "duplicate_credential"
	AuthorizationCoreUnavailable     AuthorizationFailure = "core_unavailable"
)

func (f AuthorizationFailure) Error() string { return string(f) }

type User struct {
	ID          string
	Credentials map[string]string
}
type CoreAuthorization struct {
	Revision uint64
	Users    []User
	Digest   string
}
type Desired struct {
	CoreAuthorization
	Stopped bool
}
type Sync struct {
	Accepted []string
	Archived []string
	Desired  *Desired
}

type CoreCounter struct {
	ID      uint64
	User    string
	RX, TX  uint64
	Retired bool `json:",omitempty"`
}

type CoreCounterPage struct {
	Generation    string
	Through, Next uint64
	Counters      []CoreCounter
}

type CoreCounterAck struct {
	Generation string
	Counters   []CoreCounter
}

type CoreStatus struct {
	Generation  string
	Version     string
	Revision    uint64
	Digest      string
	Inbounds    map[string]string
	Ports       map[string]uint16
	Users       []string
	Connections int
}

func UserDigest(users []User) string {
	data, _ := json.Marshal(users)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
