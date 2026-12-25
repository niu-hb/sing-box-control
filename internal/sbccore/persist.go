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
	// Offline cleanup leaves an empty file to keep local users disabled.
	if err == nil && len(data) == 0 {
		return
	}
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
// It fails when a restart could still bring the withdrawn users back.
func (r *Runtime) Clear() error {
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
	_, err := r.save(protocol.CoreAuthorization{})
	r.mu.Lock()
	r.unsaved, r.stale = false, err != nil
	r.mu.Unlock()
	return err
}

// save replaces the saved authorization. If that fails, it empties the file instead, which
// works on a full disk. Core then restarts without users until the Agent returns, rather
// than with users that were withdrawn. It returns an error only if the old users remain.
func (r *Runtime) save(authorization protocol.CoreAuthorization) (saved bool, err error) {
	if r.stateFile == "" {
		return true, nil
	}
	data, err := json.Marshal(authorization)
	if err == nil {
		err = writePrivateFile(r.stateFile, data)
	}
	if err == nil {
		return true, nil
	}
	if emptyErr := emptyPrivateFile(r.stateFile); emptyErr != nil {
		return false, errors.Join(err, emptyErr)
	}
	log.Printf("core authorization not saved, emptied the saved one: %v", err)
	return false, nil
}

func emptyPrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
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
