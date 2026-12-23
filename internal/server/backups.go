package server

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"sing-box-control/internal/core"
)

const (
	backupDirectory  = "backups"
	backupNameLayout = "control-20060102.tar.gz"
	backupCopies     = 7
	// A failed backup is retried at the next check, so the interval must divide a day.
	backupCheckInterval = time.Hour
)

type backupFile struct {
	Name string
	At   time.Time
	Size uint64
}

func (b backupFile) AtLabel() string { return b.At.UTC().Format(time.DateTime) }

// runBackups keeps one backup per UTC day. Checking at startup covers a midnight missed while stopped.
func (s *Server) runBackups(ctx context.Context, configFile string) {
	for {
		err := s.dailyBackup(configFile, time.Now().UTC())
		if err != nil {
			log.Printf("scheduled backup: %v", err)
		}
		s.backupFailed.Store(err != nil)
		if !core.Wait(ctx, time.Until(time.Now().Truncate(backupCheckInterval).Add(backupCheckInterval))) {
			return
		}
	}
}

func (s *Server) dailyBackup(configFile string, now time.Time) error {
	dir := filepath.Join(s.config.DataDir, backupDirectory)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	output := filepath.Join(dir, now.Format(backupNameLayout))
	if _, err := os.Stat(output); err == nil {
		return s.pruneBackups()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	includes, err := BackupFiles(s.config)
	if err != nil {
		return err
	}
	if err := core.Backup(BackupStore(s.config), s.config.DataDir, configFile, output, includes...); err != nil {
		return err
	}
	log.Printf("scheduled backup written to %s", output)
	return s.pruneBackups()
}

// backups lists scheduled backups from oldest to newest and ignores any other file.
func (s *Server) backups() ([]backupFile, error) {
	entries, err := os.ReadDir(filepath.Join(s.config.DataDir, backupDirectory))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []backupFile
	for _, entry := range entries {
		if _, err := time.Parse(backupNameLayout, entry.Name()); err != nil {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files = append(files, backupFile{Name: entry.Name(), At: info.ModTime(), Size: uint64(info.Size())})
	}
	return files, nil
}

func (s *Server) pruneBackups() error {
	files, err := s.backups()
	if err != nil {
		return err
	}
	for len(files) > backupCopies {
		if err := os.Remove(filepath.Join(s.config.DataDir, backupDirectory, files[0].Name)); err != nil {
			return err
		}
		files = files[1:]
	}
	return nil
}

func (s *Server) loadBackupState(view *pageView) error {
	files, err := s.backups()
	if err != nil {
		return err
	}
	if len(files) > 0 {
		view.LastBackup = &files[len(files)-1]
	}
	view.BackupFailed = s.backupFailed.Load()
	return nil
}
