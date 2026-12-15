package core

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func RunAs(account string, args []string, supplementaryGroups ...string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	options := []string{"-u", account}
	if len(supplementaryGroups) != 0 {
		options = append(options, "-g", account)
		for _, group := range supplementaryGroups {
			options = append(options, "-G", group)
		}
	}
	options = append(options, "--", binary)
	child := exec.Command("/usr/sbin/runuser", append(options, args...)...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	return child.Run()
}

func StatusSnapshot(data map[string]any) {
	dir := os.Getenv("RUNTIME_DIRECTORY")
	if dir == "" || !filepath.IsAbs(dir) {
		return
	}
	data["version"] = Version
	contents, err := json.Marshal(data)
	if err == nil {
		err = Atomic(filepath.Join(dir, "status.json"), contents, 0644)
	}
	if err != nil {
		log.Printf("status snapshot: %v", err)
	}
}

func BasicStatus(unit string) error {
	name := strings.TrimSuffix(unit, ".service")
	data := map[string]any{}
	if err := Load(filepath.Join("/run", name, "status.json"), &data); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := exec.Command("systemctl", "show", "--property=ActiveState", "--value", unit).Output()
	if err != nil {
		return err
	}
	data["version"], data["service"] = Version, strings.TrimSpace(string(b))
	return json.NewEncoder(os.Stdout).Encode(data)
}
