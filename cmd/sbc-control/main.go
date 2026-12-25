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
		case "initialized", "init", "admin", "backup", "transport", "status", "check", "run":
			if args[0] == "transport" && len(args) == 3 && (args[1] == "rollback" || args[1] == "renew") && args[2] == "--restart" {
				if err := core.RunAs(componentName, []string{"transport", args[1]}); err != nil {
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
	if args[0] == "backup" {
		includes, err := server.BackupFiles(c)
		if err != nil {
			return err
		}
		return core.BackupCommand(server.BackupStore(c), c.DataDir, *configFile, includes, args[1:])
	}
	if args[0] == "check" {
		return check(c)
	}
	if args[0] == "initialized" {
		return initialized(c)
	}
	db, err := core.Open(c.DataDir, c.SQLite)
	if err != nil {
		return err
	}
	switch args[0] {
	case "init":
		return account(db, args[1:], false)
	case "admin":
		if len(args) < 2 || args[1] != "reset-password" {
			return errors.New("use admin reset-password")
		}
		return account(db, args[2:], true)
	case "transport":
		if len(args) < 2 || (args[1] != "rollback" && args[1] != "renew") {
			return errors.New("use transport rollback or transport renew")
		}
		f := flag.NewFlagSet("transport "+args[1], flag.ContinueOnError)
		restart := f.Bool("restart", false, "restart the installed systemd service")
		if err := f.Parse(args[2:]); err != nil {
			return err
		}
		if args[1] == "renew" {
			renewed, err := server.RenewSelfSigned(c)
			if err != nil {
				return err
			}
			fmt.Printf("新证书 %s\n重启 %s 后启用。\n", renewed.Certificate, serviceUnit)
		} else if err := server.RollbackConfig(db, c); err != nil {
			return err
		}
		if *restart {
			return exec.Command("systemctl", "restart", serviceUnit).Run()
		}
		return nil
	case "status", "run":
		access, err := server.AccessSetup(c)
		if err != nil {
			return err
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
		return service.Run(ctx, access, *configFile)
	}
	return errors.New("unknown command; see help")
}

// check runs before an upgrade commits, so it must not migrate the database.
func check(c core.ServerConfig) error {
	if _, err := server.AccessSetup(c); err != nil {
		return err
	}
	db, exists, err := core.Existing(c.DataDir, c.SQLite)
	if err != nil || !exists {
		return err
	}
	return server.CheckState(db)
}

// initialized only reads, as the installer runs it before saving a backup.
func initialized(c core.ServerConfig) error {
	db, exists, err := core.Existing(c.DataDir, c.SQLite)
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("run init to create the administrator")
	}
	return server.CheckInitialized(db)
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
