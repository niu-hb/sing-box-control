package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxBackup      = 256 << 20
	backupOverhead = 8 << 10
	backupManifest = "included-files.json"
)

func BackupCommand(db Store, dataDir, config string, includes, args []string) error {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	output := flags.String("output", "", "archive path")
	flags.Func("include", "additional file to include; repeat for multiple files", func(file string) error {
		if file == "" {
			return errors.New("include requires a file path")
		}
		includes = append(includes, file)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *output == "" {
		return errors.New("specify --output")
	}
	if err := Backup(db, dataDir, config, *output, includes...); err != nil {
		return err
	}
	_, err := fmt.Fprintln(os.Stdout, *output)
	return err
}

// Backup writes a plain archive that holds credentials, so only its owner may read it.
func Backup(db Store, dataDir, config, output string, includes ...string) error {
	tmp, err := os.MkdirTemp("", ".sbc-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snapshot, err := openBackupSnapshot(db, tmp)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	entries := make(map[string]string)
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
	manifest, err := addBackupFiles(entries, includes)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	compressor := gzip.NewWriter(&b)
	tarWriter := tar.NewWriter(compressor)
	remaining := int64(maxBackup - backupOverhead)
	info, err := snapshot.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > remaining {
		return errors.New("database snapshot is not a regular file or exceeds the archive size limit")
	}
	if err := writeBackupEntry(tarWriter, "control.db", info.Size(), snapshot); err != nil {
		return err
	}
	remaining -= info.Size()
	if len(manifest) > 0 {
		data, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		if err := writeBackupEntry(tarWriter, backupManifest, int64(len(data)), bytes.NewReader(data)); err != nil {
			return err
		}
	}
	for name, file := range entries {
		size, err := backupFile(tarWriter, name, file, remaining)
		if err != nil {
			return err
		}
		remaining -= size
	}
	if err := errors.Join(tarWriter.Close(), compressor.Close()); err != nil {
		return err
	}
	return Atomic(output, b.Bytes(), 0600)
}

func openBackupSnapshot(db Store, tmp string) (*os.File, error) {
	name := "control.db"
	if db.SnapshotAccount != "" {
		const subdir = "sqlite"
		if err := prepareSnapshotDirectory(tmp, subdir, db.SnapshotAccount); err != nil {
			return nil, err
		}
		name = filepath.Join(subdir, name)
	}
	if err := db.Snapshot(filepath.Join(tmp, name)); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// The service user can write the snapshot directory. Keep privileged reads inside the staging root.
	return root.Open(name)
}

func prepareSnapshotDirectory(root, subdir, account string) error {
	owner, err := user.Lookup(account)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(owner.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(owner.Gid)
	if err != nil {
		return err
	}
	if err := os.Chmod(root, 0711); err != nil {
		return err
	}
	dir := filepath.Join(root, subdir)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	return os.Chown(dir, uid, gid)
}

func addBackupFiles(entries map[string]string, includes []string) (map[string]string, error) {
	manifest := make(map[string]string)
	seen := make(map[string]bool)
	for _, file := range includes {
		abs, err := filepath.Abs(file)
		if err != nil {
			return nil, err
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		name := "files/" + strconv.Itoa(len(manifest)+1)
		manifest[name], entries[name] = abs, abs
	}
	return manifest, nil
}

func backupFile(writer *tar.Writer, name, filename string, remaining int64) (size int64, err error) {
	info, err := os.Stat(filename)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("backup input is not a regular file: %s", filename)
	}
	file, err := os.Open(filename)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err = file.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > remaining {
		return 0, fmt.Errorf("backup input is not a regular file or exceeds the remaining archive size: %s", filename)
	}
	return info.Size(), writeBackupEntry(writer, name, info.Size(), file)
}

func writeBackupEntry(writer *tar.Writer, name string, size int64, source io.Reader) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Typeflag: tar.TypeReg, Size: size}); err != nil {
		return err
	}
	_, err := io.CopyN(writer, source, size)
	return err
}

func Restore(input, dest string) error {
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
	archive, err := os.Open(input)
	if err != nil {
		return err
	}
	defer archive.Close()
	unzipped, err := gzip.NewReader(archive)
	if err != nil {
		return fmt.Errorf("invalid backup archive: %w", err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	reader := tar.NewReader(io.LimitReader(unzipped, maxBackup))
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
	if err := checkBackupManifest(tmp, seen); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func checkBackupManifest(dir string, seen map[string]bool) error {
	var manifest map[string]string
	if seen[backupManifest] {
		if err := Load(filepath.Join(dir, backupManifest), &manifest); err != nil {
			return fmt.Errorf("cannot read included files manifest: %w", err)
		}
	}
	for name, original := range manifest {
		if !backupExtraFile(name) || !seen[name] || original == "" {
			return errors.New("invalid included files manifest")
		}
	}
	for name := range seen {
		if backupExtraFile(name) && manifest[name] == "" {
			return errors.New("backup contains an unlisted included file")
		}
	}
	return nil
}

func backupExtraFile(name string) bool {
	value, ok := strings.CutPrefix(name, "files/")
	number, err := strconv.Atoi(value)
	return ok && err == nil && number > 0 && strconv.Itoa(number) == value
}

func validBackupName(name string) bool {
	switch name {
	case "control.db", "configuration.json", "identity.json", "users.key", "transport.json", backupManifest:
		return true
	}
	if backupExtraFile(name) {
		return true
	}
	if path.Clean(name) != name || strings.ContainsAny(name, "\\:") {
		return false
	}
	p := strings.Split(name, "/")
	return len(p) == 3 && p[0] == "tls" && strings.HasPrefix(p[1], "pair-") &&
		(p[2] == "certificate.pem" || p[2] == "private.key")
}
