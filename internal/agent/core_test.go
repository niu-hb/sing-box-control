package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"sing-box-control/internal/protocol"
)

// fakeCore answers the management requests that one collection makes.
func fakeCore(t *testing.T, generation string, counters []protocol.CoreCounter) *Agent {
	t.Helper()
	mux := http.NewServeMux()
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
	}
	mux.HandleFunc("GET /status", reply(protocol.CoreStatus{Generation: generation}))
	mux.HandleFunc("GET /counters", reply(protocol.CoreCounterPage{Generation: generation, Counters: counters}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &Agent{core: &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}}}
}

func TestCollectCoreReportsEveryByteOnce(t *testing.T) {
	old := checkpoint{CoreGeneration: "g1", CoreCounters: map[string]counter{"1": {RX: 100, TX: 50}}}
	user := func(rx, tx uint64) []protocol.Traffic {
		return []protocol.Traffic{{Source: "user", Subject: "u", RX: rx, TX: tx}}
	}
	for name, c := range map[string]struct {
		generation string
		counter    protocol.CoreCounter
		want       []protocol.Traffic
	}{
		"growth":           {"g1", protocol.CoreCounter{ID: 1, User: "u", RX: 130, TX: 60}, user(30, 10)},
		"no change":        {"g1", protocol.CoreCounter{ID: 1, User: "u", RX: 100, TX: 50}, nil},
		"new counter":      {"g1", protocol.CoreCounter{ID: 2, User: "u", RX: 7, TX: 8}, user(7, 8)},
		"counter restarts": {"g1", protocol.CoreCounter{ID: 1, User: "u", RX: 20, TX: 60}, user(20, 60)},
		// The new process already counted more than the old one.
		"Core restarts": {"g2", protocol.CoreCounter{ID: 1, User: "u", RX: 200, TX: 70}, user(200, 70)},
		"local user": {"g1", protocol.CoreCounter{ID: 3, User: protocol.LocalUserPrefix + "me", RX: 1, TX: 2},
			[]protocol.Traffic{{Source: localSource, Subject: "me", RX: 1, TX: 2}}},
	} {
		t.Run(name, func(t *testing.T) {
			a := fakeCore(t, c.generation, []protocol.CoreCounter{c.counter})
			var current checkpoint
			traffic, _, err := a.collectCore(context.Background(), old, &current, &protocol.Status{})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(traffic, c.want) {
				t.Errorf("got %+v, want %+v", traffic, c.want)
			}
			if current.CoreGeneration != c.generation || len(current.CoreCounters) != 1 {
				t.Errorf("unexpected checkpoint %+v", current)
			}
		})
	}
}

func TestCollectCoreAcknowledgesOnlyRetiredCounters(t *testing.T) {
	retired := protocol.CoreCounter{ID: 2, User: "gone", RX: 5, Retired: true}
	a := fakeCore(t, "g1", []protocol.CoreCounter{{ID: 1, User: "u", RX: 1}, retired})
	_, ack, err := a.collectCore(context.Background(), checkpoint{}, new(checkpoint), &protocol.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (protocol.CoreCounterAck{Generation: "g1", Counters: []protocol.CoreCounter{retired}}); !reflect.DeepEqual(ack, want) {
		t.Errorf("got %+v, want %+v", ack, want)
	}
}

func TestAuthorizationFailuresAreCountedPerTarget(t *testing.T) {
	var ctl coreControl
	first := protocol.Desired{CoreAuthorization: protocol.CoreAuthorization{Revision: 3, Digest: "a"}}
	ctl.recordAuthorizationResult(first, errors.Join(errors.New("HTTP 409"), protocol.AuthorizationRevisionConflict))
	ctl.recordAuthorizationResult(first, errCoreUnavailable)
	if got := ctl.Authorization; got.FailedRevision != 3 || got.ConsecutiveFailures != 2 || got.FailureReason != protocol.AuthorizationCoreUnavailable {
		t.Errorf("unexpected failures %+v", got)
	}
	// Users that are still saved on the node keep the alert, although the revision matches.
	ctl.observeAuthorization(protocol.CoreStatus{Revision: 3, Digest: "a", Stale: true})
	if ctl.Authorization.ConsecutiveFailures != 2 {
		t.Error("a stale authorization cleared the failures")
	}
	second := first
	second.Revision = 4
	ctl.recordAuthorizationResult(second, errCoreUnavailable)
	if got := ctl.Authorization; got.FailedRevision != 4 || got.ConsecutiveFailures != 1 {
		t.Errorf("a new target kept the old count: %+v", got)
	}
	ctl.observeAuthorization(protocol.CoreStatus{Revision: 4, Digest: "a"})
	if got := ctl.Authorization; got.FailedRevision != 0 || got.ConsecutiveFailures != 0 {
		t.Errorf("an applied target kept its failures: %+v", got)
	}
}
