package core

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const maxBackup = 256 << 20

func Backup(db Store, dataDir, config, output, password string) error {
	tmp, err := os.MkdirTemp(dataDir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snapshot := filepath.Join(tmp, "control.db")
	if err = db.Snapshot(snapshot); err != nil {
		return err
	}
	entries := map[string]string{"control.db": snapshot}
	if config != "" {
		entries["configuration.json"] = config
	}
	for _, name := range []string{"identity.json", "users.key", "transport.json"} {
		file := filepath.Join(dataDir, name)
		if _, err = os.Stat(file); err == nil {
			entries[name] = file
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	tlsDir := filepath.Join(dataDir, "tls")
	err = filepath.WalkDir(tlsDir, func(filename string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("unexpected file in managed TLS directory")
		}
		name, err := filepath.Rel(dataDir, filename)
		if err == nil {
			entries[filepath.ToSlash(name)] = filename
		}
		return err
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var b bytes.Buffer
	tarWriter := tar.NewWriter(&b)
	for name, file := range entries {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if len(data)+b.Len() > maxBackup-8192 {
			return errors.New("backup exceeds the supported size")
		}
		if err = tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0600, Typeflag: tar.TypeReg, Size: int64(len(data))}); err != nil {
			return err
		}
		if _, err = tarWriter.Write(data); err != nil {
			return err
		}
	}
	if err = tarWriter.Close(); err != nil {
		return err
	}
	encrypted, err := Seal(b.Bytes(), password)
	if err != nil {
		return err
	}
	return Atomic(output, encrypted, 0600)
}

func Restore(input, dest, password string) error {
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("restore destination must not exist")
	}
	st, err := os.Stat(input)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > maxBackup {
		return errors.New("invalid backup archive size")
	}
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	plain, err := Unseal(b, password)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	reader := tar.NewReader(bytes.NewReader(plain))
	seen := map[string]bool{}
	for {
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := h.Name
		if h.Typeflag != tar.TypeReg || !validBackupName(name) || seen[name] || h.Size < 0 || h.Size > maxBackup {
			return errors.New("invalid backup entry")
		}
		seen[name] = true
		data, err := io.ReadAll(reader)
		if err != nil {
			return err
		}
		file := filepath.Join(tmp, filepath.FromSlash(name))
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return err
		}
		if err = Atomic(file, data, 0600); err != nil {
			return err
		}
	}
	if !seen["control.db"] {
		return errors.New("backup contains no database")
	}
	return os.Rename(tmp, dest)
}

func validBackupName(name string) bool {
	switch name {
	case "control.db", "configuration.json", "identity.json", "users.key", "transport.json":
		return true
	}
	if path.Clean(name) != name || strings.ContainsAny(name, "\\:") {
		return false
	}
	p := strings.Split(name, "/")
	return len(p) == 3 && p[0] == "tls" && strings.HasPrefix(p[1], "pair-") &&
		(p[2] == "certificate.pem" || p[2] == "private.key")
}
