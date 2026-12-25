package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"sing-box-control/internal/agent"
	"sing-box-control/internal/core"
)

const defaultConfig = "/etc/sing-box-control/agent.json"
const defaultCoreConfig = "/etc/sing-box-control/core.json"
const componentName = "sbc-agent"
const serviceUnit = componentName + ".service"
const coreSocketGroup = "sbc-core-socket"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(args []string) error {
	original := args
	f := flag.NewFlagSet(componentName, flag.ContinueOnError)
	f.Usage = help
	file := f.String("config", defaultConfig, "agent configuration file")
	supportsClear := f.Bool("supports-core-clear", false, "check support for clearing saved Core users")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	// Older Agents reject this flag before opening their database.
	if *supportsClear {
		return nil
	}
	args = f.Args()
	if len(args) == 0 || args[0] == "help" {
		help()
		return nil
	}
	if args[0] == "version" {
		fmt.Println(core.Version)
		return nil
	}
	if args[0] == "restore" {
		return restore(args[1:])
	}
	if args[0] == "status" && *file == defaultConfig && os.Geteuid() > 0 {
		if cfg, err := os.Open(defaultConfig); errors.Is(err, os.ErrPermission) {
			return core.BasicStatus(serviceUnit)
		} else if err == nil {
			if err := cfg.Close(); err != nil {
				return err
			}
		}
	}
	if os.Geteuid() == 0 && *file == defaultConfig {
		switch args[0] {
		case "status", "run":
			return core.RunAs(componentName, original, coreSocketGroup)
		case "enroll", "check":
			return core.RunAs(componentName, original)
		}
	}
	c := core.AgentDefaults()
	if args[0] == "configure" {
		return configure(*file, c, args[1:])
	}
	if err := core.Load(*file, &c); err != nil {
		return err
	}
	if args[0] == "backup" {
		var includes []string
		db := core.StateStore(c.DataDir, c.SQLite)
		if *file == defaultConfig {
			includes = append(includes, defaultCoreConfig)
			if os.Geteuid() == 0 {
				db.SnapshotAccount = componentName
			}
		}
		if c.CAFile != "" {
			includes = append(includes, c.CAFile)
		}
		return core.BackupCommand(db, c.DataDir, *file, includes, args[1:])
	}
	if args[0] == "check" {
		return check(c)
	}
	db, err := core.Open(c.DataDir, c.SQLite)
	if err != nil {
		return err
	}
	a, err := agent.New(c, db)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	switch args[0] {
	case "status":
		data, err := a.Status()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(data)
	case "enroll":
		f := flag.NewFlagSet("enroll", flag.ContinueOnError)
		ticket := f.String("ticket-file", "-", "private file or - for stdin")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		return a.Enroll(ctx, *ticket)
	case "run":
		return a.Run(ctx)
	}
	return errors.New("unknown command; see help")
}

// check runs before an upgrade commits, so it must not migrate the database.
func check(c core.AgentConfig) error {
	db, exists, err := core.Existing(c.DataDir, c.SQLite)
	if err != nil {
		return err
	}
	if _, err := agent.New(c, db); err != nil || !exists {
		return err
	}
	_, err = db.Rows("local", 1)
	return err
}

func configure(file string, c core.AgentConfig, args []string) error {
	f := flag.NewFlagSet("configure", flag.ContinueOnError)
	f.StringVar(&c.DataDir, "data-dir", c.DataDir, "data directory")
	f.StringVar(&c.ManagerURL, "manager-url", "", "manager origin")
	f.StringVar(&c.Name, "name", "", "node display name")
	f.StringVar(&c.Interface, "interface", "", "monitored interface")
	f.StringVar(&c.CAFile, "ca-file", "", "private trust root")
	f.IntVar(&c.SampleInterval, "sample-interval", c.SampleInterval, "seconds between samples")
	f.IntVar(&c.ReportInterval, "report-interval", c.ReportInterval, "seconds between reports")
	if err := f.Parse(args); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("configuration already exists")
	}
	return core.Save(file, c)
}

func restore(args []string) error {
	f := flag.NewFlagSet("restore", flag.ContinueOnError)
	file := f.String("input", "", "archive path")
	dir := f.String("destination", "", "new data directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *file == "" || *dir == "" {
		return errors.New("specify --input and --destination")
	}
	return core.Restore(*file, *dir)
}

//go:embed help.txt
var helpText string

func help() {
	fmt.Print(helpText)
}
