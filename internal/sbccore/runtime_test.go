package sbccore

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"sing-box-control/internal/protocol"
)

const (
	alice = "aaaaaaaa-0000-4000-8000-000000000001"
	bob   = "bbbbbbbb-0000-4000-8000-000000000002"
	local = "local"
)

// startCore behaves like a Core process that starts with the given state directory.
func startCore(dir string) *Runtime {
	_, r := New(context.Background(), "test")
	r.Register("in", "vless", 443)
	r.Restore(dir)
	return r
}

func authorization(revision uint64, ids ...string) protocol.CoreAuthorization {
	users := []protocol.User{}
	for _, id := range ids {
		users = append(users, protocol.User{ID: id, Credentials: map[string]string{"vless": id}})
	}
	return protocol.CoreAuthorization{Revision: revision, Users: users, Digest: protocol.UserDigest(users)}
}

func connect(r *Runtime, id, localUser string, closed func()) (context.Context, bool) {
	key, _ := credentialKey("vless", id)
	ctx, _, _, ok := r.Authenticate(context.Background(), "vless", key, localUser, closed)
	return ctx, ok
}

func apply(t *testing.T, r *Runtime, want protocol.CoreAuthorization) {
	t.Helper()
	if err := r.Apply(want); err != nil {
		t.Fatalf("apply revision %d: %v", want.Revision, err)
	}
}

func expectAccess(t *testing.T, r *Runtime, id string, want bool) {
	t.Helper()
	if _, ok := connect(r, id, "", func() {}); ok != want {
		t.Errorf("access of %s = %v, want %v", id, ok, want)
	}
}

func expectNoLocalUser(t *testing.T, r *Runtime) {
	t.Helper()
	if _, ok := connect(r, alice, local, func() {}); ok {
		t.Error("a node that was managed before accepted a local user")
	}
}

func TestApplyDisconnectsOnlyWithdrawnUsers(t *testing.T) {
	r := startCore(t.TempDir())
	apply(t, r, authorization(1, alice, bob))
	var aliceClosed, bobClosed bool
	connect(r, alice, "", func() { aliceClosed = true })
	connect(r, bob, "", func() { bobClosed = true })

	apply(t, r, authorization(2, alice))
	if aliceClosed || !bobClosed {
		t.Errorf("closed: alice %v, bob %v; want only bob", aliceClosed, bobClosed)
	}
	expectAccess(t, r, alice, true)
	expectAccess(t, r, bob, false)
}

func TestLocalUsersWorkOnlyUntilFirstAuthorization(t *testing.T) {
	dir := t.TempDir()
	r := startCore(dir)
	var closed bool
	if _, ok := connect(r, alice, local, func() { closed = true }); !ok {
		t.Fatal("an independent Core refused its local user")
	}
	apply(t, r, authorization(1))
	if !closed {
		t.Error("the local user stayed connected")
	}
	expectNoLocalUser(t, r)
	expectNoLocalUser(t, startCore(dir))
}

func TestApplyRejectsInvalidAuthorization(t *testing.T) {
	r := startCore(t.TempDir())
	apply(t, r, authorization(5, alice))
	wrongDigest := authorization(6, bob)
	wrongDigest.Digest = "other"
	badCredential := authorization(6, bob)
	badCredential.Users[0].Credentials["vless"] = "short"
	badCredential.Digest = protocol.UserDigest(badCredential.Users)
	for name, c := range map[string]struct {
		in   protocol.CoreAuthorization
		want error
	}{
		"older revision":     {authorization(4, bob), protocol.AuthorizationRevisionConflict},
		"same revision":      {authorization(5, bob), protocol.AuthorizationRevisionConflict},
		"wrong digest":       {wrongDigest, protocol.AuthorizationDigestMismatch},
		"duplicate user":     {authorization(6, bob, bob), protocol.AuthorizationInvalidUser},
		"invalid credential": {badCredential, protocol.AuthorizationInvalidCredential},
	} {
		if err := r.Apply(c.in); err != c.want {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	expectAccess(t, r, alice, true)
	expectAccess(t, r, bob, false)
}

func TestRestartRestoresLastAuthorization(t *testing.T) {
	dir := t.TempDir()
	r := startCore(dir)
	apply(t, r, authorization(1, alice, bob))
	apply(t, r, authorization(2, alice))

	restarted := startCore(dir)
	expectAccess(t, restarted, alice, true)
	expectAccess(t, restarted, bob, false)
	if status := restarted.Status(); status.Revision != 2 || status.Unsaved || status.Stale {
		t.Errorf("unexpected status %+v", status)
	}
}

func TestClearStaysClosedAfterRestart(t *testing.T) {
	dir := t.TempDir()
	r := startCore(dir)
	apply(t, r, authorization(7, alice))
	var closed bool
	connect(r, alice, "", func() { closed = true })
	if err := r.Clear(); err != nil {
		t.Fatal(err)
	}
	if !closed {
		t.Error("clearing left a connection open")
	}
	restarted := startCore(dir)
	expectAccess(t, restarted, alice, false)
	expectNoLocalUser(t, restarted)
	// A restored Control backup can issue a lower revision than before.
	apply(t, restarted, authorization(3, bob))
	expectAccess(t, restarted, bob, true)
}

// sbc-core-clear.service empties the file, and an interrupted write may damage it.
func TestUnreadableAuthorizationAcceptsNobody(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "damaged": `{"Revision":`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, authorizationFile), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			r := startCore(dir)
			expectAccess(t, r, alice, false)
			expectNoLocalUser(t, r)
		})
	}
}

func TestFailedSaveEmptiesOldAuthorization(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs directory permissions that apply to the current user")
	}
	dir := t.TempDir()
	r := startCore(dir)
	apply(t, r, authorization(1, alice, bob))
	// The directory refuses new files, but the existing one can still be emptied, as on a full disk.
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	apply(t, r, authorization(2, alice))
	expectAccess(t, r, bob, false)
	if status := r.Status(); !status.Unsaved || status.Stale {
		t.Errorf("unexpected status %+v", status)
	}
	expectAccess(t, startCore(dir), bob, false)

	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	apply(t, r, authorization(2, alice))
	if r.Status().Unsaved {
		t.Error("repeating the same authorization did not save it")
	}
	expectAccess(t, startCore(dir), alice, true)
}

func TestStaleAuthorizationIsReportedUntilReplaced(t *testing.T) {
	dir := t.TempDir()
	r := startCore(dir)
	apply(t, r, authorization(1, alice, bob))
	// A directory in place of the file can neither be replaced nor emptied.
	path := filepath.Join(dir, authorizationFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0700); err != nil {
		t.Fatal(err)
	}
	apply(t, r, authorization(2, alice))
	expectAccess(t, r, bob, false)
	if status := r.Status(); !status.Unsaved || !status.Stale {
		t.Errorf("unexpected status %+v", status)
	}
	if err := r.Clear(); err == nil {
		t.Error("clearing reported success while the old authorization remained")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	apply(t, r, authorization(2, alice))
	if status := r.Status(); status.Unsaved || status.Stale {
		t.Errorf("unexpected status %+v", status)
	}
	expectAccess(t, startCore(dir), bob, false)
}

func TestWithdrawnUserCountersWaitForAcknowledgment(t *testing.T) {
	r := startCore(t.TempDir())
	apply(t, r, authorization(1, alice, bob))
	ctx, _ := connect(r, bob, "", func() {})
	_, traffic := User(ctx)
	traffic.AddRX(100)
	apply(t, r, authorization(2, alice))

	page := r.counterPage(0, 0)
	if len(page.Counters) != 1 || !page.Counters[0].Retired || page.Counters[0].RX != 100 {
		t.Fatalf("unexpected counters %+v", page.Counters)
	}
	ack := protocol.CoreCounterAck{Generation: page.Generation, Counters: page.Counters}
	traffic.AddTX(5)
	r.acknowledgeCounters(ack)
	page = r.counterPage(0, 0)
	if len(page.Counters) != 1 || page.Counters[0].TX != 5 {
		t.Fatalf("bytes counted after the sample were dropped: %+v", page.Counters)
	}
	ack.Counters = page.Counters
	r.acknowledgeCounters(ack)
	if page = r.counterPage(0, 0); len(page.Counters) != 0 {
		t.Fatalf("acknowledged counters remain: %+v", page.Counters)
	}
	// A copy loop can report its last bytes after that.
	traffic.AddRX(3)
	if page = r.counterPage(0, 0); len(page.Counters) != 1 || page.Counters[0].RX != 3 {
		t.Errorf("late bytes were lost: %+v", page.Counters)
	}
}
