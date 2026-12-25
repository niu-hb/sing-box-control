package sbccore

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"

	"sing-box-control/internal/protocol"
)

const authorizationFile = "authorization.json"

// Restore loads the last authorization from the state directory and keeps later
// changes there, so that Core serves its users after a restart without the Agent.
// A node that was authorized before never falls back to its local users, even
// when the saved snapshot can no longer be applied.
func (r *Runtime) Restore(dir string) {
	if dir == "" {
		return
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.stateFile = filepath.Join(dir, authorizationFile)
	data, err := os.ReadFile(r.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	r.mu.Lock()
	r.managed = true
	r.mu.Unlock()
	var saved protocol.CoreAuthorization
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err == nil && saved.Revision != 0 {
		_, err = r.apply(saved)
	}
	if err != nil {
		log.Printf("restore core authorization: %v", err)
	}
}

// Clear withdraws every user and forgets the revision, so that a stopped node stays
// closed after a reboot and accepts whichever authorization it receives next.
func (r *Runtime) Clear() {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.mu.Lock()
	revoked := make([]func(), 0, len(r.sessions))
	for s := range r.sessions {
		revoked = append(revoked, s.close)
		delete(r.sessions, s)
	}
	r.managed, r.grants, r.users, r.revision, r.digest = true, nil, nil, 0, ""
	r.mu.Unlock()
	for _, closeSession := range revoked {
		closeSession()
	}
	r.save(protocol.CoreAuthorization{})
}

// save only logs failures because an authorization change must take effect even
// when the disk is full. The Agent applies a newer snapshot again after a restart.
func (r *Runtime) save(authorization protocol.CoreAuthorization) {
	if r.stateFile == "" {
		return
	}
	data, err := json.Marshal(authorization)
	if err == nil {
		err = writePrivateFile(r.stateFile, data)
	}
	if err != nil {
		log.Printf("save core authorization: %v", err)
	}
}

// writePrivateFile replaces the file atomically. os.CreateTemp restricts it to its owner.
func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
