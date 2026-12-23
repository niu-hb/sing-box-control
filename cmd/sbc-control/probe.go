package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/probe"
)

func probeCommand(args []string) error {
	f := flag.NewFlagSet("probe", flag.ContinueOnError)
	var cfg probe.Config
	f.StringVar(&cfg.ManagerURL, "manager-url", "", "HTTPS Control origin")
	f.StringVar(&cfg.TokenFile, "token-file", "", "private diagnostic subscription token file or - for stdin")
	f.StringVar(&cfg.CAFile, "ca-file", "", "trusted Control CA certificate")
	f.StringVar(&cfg.SingBox, "sing-box", "sing-box", "sing-box client executable")
	interval := f.Duration("interval", 0, "repeat interval (once by default)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *interval != 0 && *interval < time.Minute {
		return errors.New("probe interval must be at least one minute")
	}
	if *interval != 0 && cfg.TokenFile == "-" {
		return errors.New("repeated probes require a token file")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for {
		ok, total, err := probe.Run(ctx, cfg)
		if err == nil {
			fmt.Printf("已上报拨测结果，通过 %d/%d 个入口。\n", ok, total)
		} else if *interval == 0 {
			return err
		} else if ctx.Err() == nil {
			log.Printf("公网拨测失败: %v", err)
		}
		if *interval == 0 || !core.Wait(ctx, *interval) {
			return nil
		}
	}
}
