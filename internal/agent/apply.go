package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

type pendingApply struct {
	Before []byte
	Mode   uint32
}

var userID = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)

func (a *Agent) apply(ctx context.Context, want protocol.Desired, current Applied) error {
	if want.Revision <= current.Revision || want.Digest != protocol.UserDigest(want.Users) || len(want.Users) > 3000 {
		return errors.New("期望版本或摘要无效")
	}
	if err := a.recover(ctx); err != nil {
		return err
	}
	if err := a.compatible(ctx); err != nil {
		return err
	}
	path := a.Config.BoxConfig
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return errors.New("托管配置必须是普通文件")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		return errors.New("无法读取托管配置")
	}
	target := path + "#" + strings.Join(a.Config.ManagedInbounds(), ",")
	if current.Target != "" && current.Target != target {
		return errors.New("托管目标与已应用版本不一致")
	}
	next, owned, protocols, err := a.renderConfig(before, want.Users, current.Owned, current.Revision == 0 && a.Config.AdoptMatchingUsers)
	if err != nil {
		return err
	}
	if !a.Config.ApplyValidates {
		if err := a.checkCandidate(ctx, path, next); err != nil {
			return err
		}
	}
	if a.Config.StatsAddress != "" {
		if sampleErr := a.collect(ctx); sampleErr != nil {
			log.Printf("pre-reload sampling: %v", sampleErr)
		}
	}
	currentBytes, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(currentBytes, before) {
		return errors.New("托管配置在校验期间已变化")
	}
	if err = a.DB.Write(core.Put("local", "pending", pendingApply{before, uint32(st.Mode().Perm())})); err != nil {
		return err
	}
	if err = core.Atomic(path, next, st.Mode().Perm()); err == nil {
		err = a.reload(ctx)
	}
	if err != nil {
		if recoverErr := a.recover(context.WithoutCancel(ctx)); recoverErr != nil {
			return errors.New("应用失败且恢复需要处理")
		}
		return errors.New("应用失败，已恢复上一份配置")
	}
	if err := a.DB.Write(core.Drop("local", "pending") + core.Put("local", "applied", Applied{Revision: want.Revision, Message: "已生效", Owned: owned, Target: target, Inbounds: protocols})); err != nil {
		return err
	}
	if a.Config.StatsAddress != "" {
		if sampleErr := a.collect(ctx); sampleErr != nil {
			log.Printf("post-reload sampling: %v", sampleErr)
		}
	}
	return nil
}
func (a *Agent) checkCandidate(ctx context.Context, path string, next []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".control-check-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, writeErr := f.Write(next)
	if err = errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if err = command(ctx, a.Config.BoxBinary, "check", "-c", name); err != nil {
		return errors.New("sing-box 配置检查未通过")
	}
	return nil
}

func (a *Agent) compatible(ctx context.Context) error {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(c, a.Config.BoxBinary, "version").Output()
	if err != nil {
		return errors.New("无法读取 sing-box 版本")
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 || fields[0] != "sing-box" || fields[1] != "version" || !slices.Contains(a.Config.BoxVersions, fields[2]) {
		return errors.New("当前 sing-box 版本未列入验证清单")
	}
	return nil
}

func updateStatsUsers(conf map[string]json.RawMessage, users []protocol.User, oldNames, otherNames map[string]bool) error {
	var exp map[string]json.RawMessage
	if json.Unmarshal(conf["experimental"], &exp) != nil || len(exp["v2ray_api"]) == 0 {
		return nil
	}
	var api map[string]json.RawMessage
	if json.Unmarshal(exp["v2ray_api"], &api) != nil || len(api["stats"]) == 0 {
		return nil
	}
	var stats map[string]json.RawMessage
	if json.Unmarshal(api["stats"], &stats) != nil || stats == nil {
		return errors.New("invalid configured Stats API")
	}
	var existing []string
	if raw := stats["users"]; len(raw) > 0 && json.Unmarshal(raw, &existing) != nil {
		return errors.New("invalid Stats API user list")
	}
	names := make([]string, 0, len(existing)+len(users))
	for _, name := range existing {
		if (!oldNames[name] || otherNames[name]) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, u := range users {
		if !slices.Contains(names, u.ID) {
			names = append(names, u.ID)
		}
	}
	stats["users"], _ = json.Marshal(names)
	api["stats"], _ = json.Marshal(stats)
	exp["v2ray_api"], _ = json.Marshal(api)
	conf["experimental"], _ = json.Marshal(exp)
	return nil
}

func (a *Agent) reload(ctx context.Context) error {
	if err := command(ctx, a.Config.BoxReload[0], a.Config.BoxReload[1:]...); err != nil {
		return err
	}
	if !core.Wait(ctx, 500*time.Millisecond) {
		return ctx.Err()
	}
	if _, ok := a.service(ctx); !ok {
		return errors.New("sing-box service is not active")
	}
	return nil
}

func command(ctx context.Context, name string, args ...string) error {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return exec.CommandContext(c, name, args...).Run()
}

func (a *Agent) recover(ctx context.Context) error {
	var p pendingApply
	ok, err := a.DB.Get("local", "pending", &p)
	if err != nil || !ok {
		return err
	}
	if a.Config.BoxConfig == "" {
		return errors.New("previous managed configuration requires recovery")
	}
	if err = core.Atomic(a.Config.BoxConfig, p.Before, os.FileMode(p.Mode)); err != nil {
		return err
	}
	if err = a.reload(ctx); err != nil {
		return err
	}
	return a.DB.Write(core.Drop("local", "pending"))
}
