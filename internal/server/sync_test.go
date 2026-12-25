package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"sing-box-control/internal/subscription"
)

const megabyte = 1 << 20

// testNode is an enrolled node together with the Control it reports to.
type testNode struct {
	t         *testing.T
	s         *Server
	id, token string
}

func newTestNode(t *testing.T) *testNode {
	t.Helper()
	if _, err := exec.LookPath("sqlite3"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("sqlite3 is required in CI")
		}
		t.Skip("sqlite3 is not installed")
	}
	t.Parallel()
	config := core.ServerDefaults()
	config.DataDir, config.BootstrapUserName = t.TempDir(), ""
	db, err := core.Open(config.DataDir, config.SQLite)
	if err == nil {
		err = Initialize(db, "admin", core.Token(), false)
	}
	if err != nil {
		t.Fatal(err)
	}
	n := &testNode{t: t}
	if n.s, err = New(config, db); err != nil {
		t.Fatal(err)
	}
	if n.s.access, err = AccessSetup(config); err != nil {
		t.Fatal(err)
	}
	var identity protocol.Identity
	ticket := n.act("node-create", url.Values{"name": {"node"}})
	n.post(n.s.enroll, "", map[string]string{"Ticket": ticket}, &identity)
	n.id, n.token = identity.ID, identity.Token
	return n
}

func (n *testNode) act(action string, form url.Values) string {
	n.t.Helper()
	_, secret, err := n.s.update(form, action, "admin")
	if err != nil {
		n.t.Fatalf("%s: %v", action, err)
	}
	return secret
}

func (n *testNode) post(handler http.HandlerFunc, token string, in, out any) {
	n.t.Helper()
	body, err := json.Marshal(in)
	if err != nil {
		n.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handler(w, r)
	if w.Code != http.StatusOK {
		n.t.Fatalf("HTTP %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		n.t.Fatal(err)
	}
}

func (n *testNode) model() Model {
	n.t.Helper()
	m, err := model(n.s.db)
	if err != nil {
		n.t.Fatal(err)
	}
	return m
}

func (n *testNode) node() Node { return n.model().Nodes[n.id] }

func (n *testNode) sync(report protocol.Report) protocol.Sync {
	n.t.Helper()
	n.s.mu.Lock()
	delete(n.s.actions, n.id) // reports of one node are rate limited
	n.s.mu.Unlock()
	report.Interval, report.Status.Pending = 30, len(report.Batches)
	var out protocol.Sync
	n.post(n.s.syncAgent, n.token, report, &out)
	return out
}

// running reports a Core that applied everything Control asked for.
func (n *testNode) running(batches ...protocol.Batch) protocol.Report {
	n.t.Helper()
	desired, err := n.s.desired(n.model(), n.id)
	if err != nil {
		n.t.Fatal(err)
	}
	return protocol.Report{CoreRunning: true, Applied: desired.Revision, AppliedInbounds: map[string]string{"in": "vless"}, Batches: batches,
		Authorization: protocol.AuthorizationStatus{AppliedDigest: desired.Digest}}
}

func (n *testNode) addUser(mode, megabytes string) string {
	n.t.Helper()
	n.act("user-save", url.Values{"name": {"user"}, "nodes": {n.id}, "traffic_mode": {mode},
		"traffic_quota_amount": {megabytes}, "traffic_quota_unit": {"M"}})
	for id := range n.model().Users {
		return id
	}
	n.t.Fatal("user was not created")
	return ""
}

func (n *testNode) maintain(now time.Time) {
	n.t.Helper()
	if err := n.s.maintainQuotas(now); err != nil {
		n.t.Fatal(err)
	}
}

func (n *testNode) expectUsed(user string, want uint64) {
	n.t.Helper()
	periods, err := n.s.latestUserQuota(user)
	if err != nil || len(periods) == 0 {
		n.t.Fatalf("no quota period: %v", err)
	}
	if got := periods[0].Used(); got != want {
		n.t.Errorf("used %d bytes, want %d", got, want)
	}
}

func userBatch(user string, bytes uint64, at time.Time) protocol.Batch {
	return protocol.Batch{ID: core.UUID(), At: at, Traffic: []protocol.Traffic{{Source: "user", Subject: user, RX: bytes}}}
}

func TestRepeatedBatchIsCountedOnce(t *testing.T) {
	n := newTestNode(t)
	user := n.addUser(quotaCalendar, "10")
	now := time.Now().UTC()
	batch := userBatch(user, 4*megabyte, now)
	for range 2 {
		if got := n.sync(n.running(batch)); len(got.Accepted) != 1 || got.Accepted[0] != batch.ID {
			t.Fatalf("batch was not acknowledged: %+v", got)
		}
	}
	n.expectUsed(user, 4*megabyte)
	// An Agent that was offline for long can still repeat a batch it never saw acknowledged.
	if err := n.s.tidyReports(now.AddDate(0, 0, reportRetentionDays)); err != nil {
		t.Fatal(err)
	}
	n.sync(n.running(batch))
	n.expectUsed(user, 4*megabyte)
	// Traffic belongs to the period in which it was sampled.
	n.sync(n.running(userBatch(user, megabyte, now.AddDate(0, -2, 0))))
	n.expectUsed(user, 4*megabyte)
}

func TestExceededQuotaWithdrawsUserUntilNextPeriod(t *testing.T) {
	n := newTestNode(t)
	user := n.addUser(quotaCalendar, "10")
	now := time.Now().UTC()
	got := n.sync(n.running(userBatch(user, 10*megabyte, now)))
	if got.Desired == nil || got.Desired.Stopped || len(got.Desired.Users) != 0 {
		t.Fatalf("the same response must withdraw the user: %+v", got.Desired)
	}
	n.maintain(calendarMonth(now).AddDate(0, 1, 0))
	if !n.model().Users[user].proxyAllowed() {
		t.Error("the next period did not restore access")
	}
	n.expectUsed(user, 0)
}

func TestDisabledUserIsWithdrawn(t *testing.T) {
	n := newTestNode(t)
	user := n.addUser(quotaPermanent, "0")
	applied := n.running()
	if got := n.sync(applied); got.Desired != nil {
		t.Fatalf("an up-to-date node received %+v", got.Desired)
	}
	n.act("user-toggle", url.Values{"id": {user}})
	got := n.sync(applied)
	if got.Desired == nil || got.Desired.Revision <= applied.Applied || len(got.Desired.Users) != 0 {
		t.Errorf("unexpected target %+v", got.Desired)
	}
}

func TestNodeIsRemovedOnlyAfterConfirmedStop(t *testing.T) {
	n := newTestNode(t)
	n.act("node-archive", url.Values{"id": {n.id}})
	target := n.sync(n.running()).Desired
	if target == nil || !target.Stopped {
		t.Fatalf("removal did not request a stop: %+v", target)
	}
	// Core is down, but the Agent has not confirmed that the saved users are gone.
	n.sync(protocol.Report{Applied: target.Revision})
	n.sync(protocol.Report{CoreStopped: true, Applied: target.Revision - 1})
	if node := n.node(); node.Archived || node.TokenHash == "" {
		t.Fatal("the node was removed without a confirmed stop")
	}
	n.sync(protocol.Report{CoreStopped: true, Applied: target.Revision})
	if node := n.node(); !node.Archived || node.TokenHash != "" {
		t.Error("the confirmed stop did not remove the node")
	}
}

func TestRestoredControlSupersedesNewerCore(t *testing.T) {
	n := newTestNode(t)
	n.addUser(quotaPermanent, "0")
	ahead := n.running()
	ahead.Applied += 50
	got := n.sync(ahead).Desired
	if got == nil || got.Stopped || got.Revision <= ahead.Applied || len(got.Users) != 1 {
		t.Errorf("unexpected target %+v", got)
	}
}

func TestSubscriptionNeverPublishesConfigurationWithoutNodes(t *testing.T) {
	n := newTestNode(t)
	user := n.addUser(quotaPermanent, "0")
	n.sync(n.running())
	m := n.model()
	node := m.Nodes[n.id]
	endpoint := subscription.Endpoint{ID: core.UUID(), Tag: "in", Protocol: "vless", Server: "node.example", Port: 443, Published: true}
	endpoint.TLS.ServerName = endpoint.Server
	node.Endpoints = []subscription.Endpoint{endpoint}
	m.Nodes[n.id] = node

	for name, c := range map[string]struct {
		change func(*Node)
		want   int
	}{
		"online":         {func(*Node) {}, http.StatusOK},
		"offline":        {func(n *Node) { n.Heartbeat = n.Heartbeat.AddDate(0, 0, -1) }, http.StatusServiceUnavailable},
		"stopped":        {func(n *Node) { n.StopRequested = true }, http.StatusServiceUnavailable},
		"group exceeded": {func(n *Node) { n.GroupBlocked = true }, http.StatusServiceUnavailable},
		"drained":        {func(n *Node) { n.Drained = true }, http.StatusServiceUnavailable},
		"no endpoint":    {func(n *Node) { n.Endpoints = nil }, http.StatusServiceUnavailable},
	} {
		changed := node
		c.change(&changed)
		m.Nodes[n.id] = changed
		for _, format := range []string{"sing-box", "clash", "base64"} {
			w := httptest.NewRecorder()
			n.s.writeSubscription(w, httptest.NewRequest(http.MethodGet, "/?format="+format, nil), m, m.Users[user])
			if w.Code != c.want {
				t.Errorf("%s as %s: HTTP %d, want %d", name, format, w.Code, c.want)
			}
		}
	}
}
