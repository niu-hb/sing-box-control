package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"sing-box-control/internal/core"
	"sing-box-control/internal/server"
)

const defaultConfig = "/etc/sing-box-control/server.json"
const componentName = "sbc-control"
const serviceUnit = componentName + ".service"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(args []string) error {
	original := args
	flags := flag.NewFlagSet(componentName, flag.ContinueOnError)
	flags.Usage = help
	configFile := flags.String("config", defaultConfig, "server configuration file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	args = flags.Args()
	if len(args) == 0 || args[0] == "help" {
		help()
		return nil
	}
	if args[0] == "version" {
		fmt.Println(core.Version)
		return nil
	}
	if args[0] == "probe" {
		return probeCommand(args[1:])
	}
	if args[0] == "restore" {
		return restore(args[1:])
	}
	if args[0] == "status" && *configFile == defaultConfig && os.Geteuid() > 0 {
		if cfg, err := os.Open(defaultConfig); errors.Is(err, os.ErrPermission) {
			return core.BasicStatus(serviceUnit)
		} else if err == nil {
			if err := cfg.Close(); err != nil {
				return err
			}
		}
	}
	if os.Geteuid() == 0 && *configFile == defaultConfig {
		switch args[0] {
		case "initialized", "init", "admin", "backup", "import-settings", "transport", "status", "check", "run":
			if args[0] == "transport" && len(args) == 3 && args[1] == "rollback" && args[2] == "--restart" {
				if err := core.RunAs(componentName, []string{"transport", "rollback"}); err != nil {
					return err
				}
				return exec.Command("systemctl", "restart", serviceUnit).Run()
			}
			return core.RunAs(componentName, original)
		}
	}
	c := core.ServerDefaults()
	if args[0] == "configure" {
		return configure(*configFile, c, args[1:])
	}
	if err := core.Load(*configFile, &c); err != nil {
		return err
	}
	db, err := core.Open(c.DataDir, c.SQLite)
	if err != nil {
		return err
	}
	switch args[0] {
	case "initialized":
		return server.CheckInitialized(db)
	case "init":
		return account(db, args[1:], false)
	case "admin":
		if len(args) < 2 || args[1] != "reset-password" {
			return errors.New("use admin reset-password")
		}
		return account(db, args[2:], true)
	case "backup":
		return backup(db, c.DataDir, *configFile, args[1:])
	case "import-settings":
		if len(args) != 2 || args[1] != "--restored-state" || *configFile == defaultConfig {
			return errors.New("use --config with a staging configuration and import-settings --restored-state")
		}
		return server.ImportSettings(db)
	case "transport":
		if len(args) < 2 || args[1] != "rollback" {
			return errors.New("use transport rollback")
		}
		f := flag.NewFlagSet("transport rollback", flag.ContinueOnError)
		restart := f.Bool("restart", false, "restart the installed systemd service")
		if err := f.Parse(args[2:]); err != nil {
			return err
		}
		if err := server.RollbackConfig(db, c); err != nil {
			return err
		}
		if *restart {
			return exec.Command("systemctl", "restart", serviceUnit).Run()
		}
		return nil
	case "status", "check", "run":
		access, err := server.AccessSetup(db, c)
		if err != nil {
			return err
		}
		if args[0] == "check" {
			return server.CheckState(db)
		}
		if args[0] == "status" {
			if err := server.CheckInitialized(db); err != nil {
				return err
			}
			payload := access.Details()
			payload["version"] = core.Version
			payload["panel_url"] = core.URL(access.Current().PublicURL, access.Current().PanelPath)
			payload["database"] = "ready"
			if exec.Command("systemctl", "is-active", "--quiet", serviceUnit).Run() == nil {
				payload["service"] = "active"
			}
			return json.NewEncoder(os.Stdout).Encode(payload)
		}
		service, err := server.New(c, db)
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return service.Run(ctx, access)
	}
	return errors.New("unknown command; see help")
}

func account(db core.Store, args []string, reset bool) error {
	f := flag.NewFlagSet("account", flag.ContinueOnError)
	user := f.String("user", "admin", "administrator username")
	passwordFile := f.String("password-file", "-", "private file or - for stdin")
	if err := f.Parse(args); err != nil {
		return err
	}
	password, err := core.ReadSecret(*passwordFile)
	if err != nil {
		return err
	}
	return server.Initialize(db, *user, password, reset)
}

func configure(configFile string, c core.ServerConfig, args []string) error {
	f := flag.NewFlagSet("configure", flag.ContinueOnError)
	f.StringVar(&c.DataDir, "data-dir", c.DataDir, "data directory")
	f.StringVar(&c.Transport.Mode, "mode", c.Transport.Mode, "http, self-signed, or files")
	f.StringVar(&c.Transport.Listen, "listen", c.Transport.Listen, "listen IP:port")
	f.StringVar(&c.Transport.PublicURL, "public-url", c.Transport.PublicURL, "public origin")
	f.StringVar(&c.Transport.PanelPath, "panel-path", core.DefaultPanelPath, "management panel path")
	f.StringVar(&c.Transport.SubscriptionPath, "subscription-path", core.DefaultSubscriptionPath, "subscription prefix")
	f.StringVar(&c.Transport.Certificate, "certificate", "", "server PEM file")
	f.StringVar(&c.Transport.Key, "key", "", "server PEM key")
	roots := f.String("certificate-roots", "", "comma-separated authorized certificate directories")
	proxies := f.String("trusted-proxies", "", "comma-separated trusted reverse proxy CIDRs")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *roots != "" {
		c.CertificateRoots = strings.Split(*roots, ",")
	}
	if *proxies != "" {
		for _, entry := range strings.Split(*proxies, ",") {
			cidr := strings.TrimSpace(entry)
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return errors.New("invalid trusted reverse proxy CIDR")
			}
			c.TrustedProxies = append(c.TrustedProxies, cidr)
		}
	}
	if _, err := os.Stat(configFile); !errors.Is(err, os.ErrNotExist) {
		return errors.New("configuration already exists")
	}
	return core.Save(configFile, c)
}

func backup(db core.Store, dir, config string, args []string) error {
	f := flag.NewFlagSet("backup", flag.ContinueOnError)
	file := f.String("output", "", "archive path")
	passwordFile := f.String("password-file", "-", "private file or - for stdin")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("specify --output")
	}
	secret, err := core.ReadSecret(*passwordFile)
	if err != nil {
		return err
	}
	if err = core.Backup(db, dir, config, *file, secret); err != nil {
		return err
	}
	fmt.Println(*file)
	return nil
}

func restore(args []string) error {
	f := flag.NewFlagSet("restore", flag.ContinueOnError)
	file := f.String("input", "", "archive path")
	dir := f.String("destination", "", "new data directory")
	passwordFile := f.String("password-file", "-", "private file or - for stdin")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *file == "" || *dir == "" {
		return errors.New("specify --input and --destination")
	}
	secret, err := core.ReadSecret(*passwordFile)
	if err != nil {
		return err
	}
	return core.Restore(*file, *dir, secret)
}

//go:embed help.txt
var helpText string

func help() {
	fmt.Print(helpText)
}
