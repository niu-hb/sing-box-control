package agent

import (
	"encoding/json"
	"errors"
	"strings"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

type inboundIdentity struct{ Name, UUID, Password, Flow string }

func (a *Agent) renderConfig(raw []byte, users []protocol.User, owned map[string]string, adopt bool) ([]byte, map[string]string, map[string]string, error) {
	var conf map[string]json.RawMessage
	if err := json.Unmarshal(raw, &conf); err != nil {
		return nil, nil, nil, errors.New("托管配置必须为严格 JSON")
	}
	var inbounds []map[string]json.RawMessage
	if err := json.Unmarshal(conf["inbounds"], &inbounds); err != nil {
		return nil, nil, nil, errors.New("托管入站不可用")
	}
	targets := map[string]bool{}
	for _, tag := range a.Config.ManagedInbounds() {
		targets[tag] = true
	}
	nextOwned := map[string]string{}
	seenTargets := map[string]string{}
	removed, preserved := map[string]bool{}, map[string]bool{}
	for _, inbound := range inbounds {
		var tag, typ string
		_ = json.Unmarshal(inbound["tag"], &tag)
		var previous []json.RawMessage
		if raw, ok := inbound["users"]; ok {
			if err := json.Unmarshal(raw, &previous); err != nil && targets[tag] {
				return nil, nil, nil, errors.New("当前托管用户列表无效")
			}
		}
		if seenTargets[tag] != "" {
			return nil, nil, nil, errors.New("托管入站标签重复")
		}
		if !targets[tag] {
			rememberLocalUsers(previous, preserved)
			continue
		}
		delete(targets, tag)

		_ = json.Unmarshal(inbound["type"], &typ)
		seenTargets[tag] = typ
		entries, err := a.renderInbound(tag, typ, previous, users, owned, nextOwned, removed, preserved, adopt)
		if err != nil {
			return nil, nil, nil, err
		}
		inbound["users"], _ = json.Marshal(entries)
	}
	if len(targets) > 0 {
		return nil, nil, nil, errors.New("存在未找到的托管入站")
	}
	conf["inbounds"], _ = json.Marshal(inbounds)
	if len(conf["experimental"]) > 0 && a.Config.StatsAddress != "" {
		if err := updateStatsUsers(conf, users, removed, preserved); err != nil {
			return nil, nil, nil, err
		}
	}
	b, err := json.MarshalIndent(conf, "", "  ")
	return b, nextOwned, seenTargets, err
}

func rememberLocalUsers(previous []json.RawMessage, names map[string]bool) {
	for _, raw := range previous {
		var user inboundIdentity
		if json.Unmarshal(raw, &user) == nil && user.Name != "" {
			names[user.Name] = true
		}
	}
}

func (a *Agent) renderInbound(tag, typ string, previous []json.RawMessage, users []protocol.User, owned, nextOwned map[string]string, removed, preserved map[string]bool, adopt bool) ([]json.RawMessage, error) {
	field := "password"
	switch typ {
	case "vless":
		field = "uuid"
	case "hysteria2", "anytls":
	default:
		return nil, errors.New("自动应用仅支持 VLESS、Hysteria2 和 AnyTLS")
	}
	names, secrets := map[string]bool{}, map[string]bool{}
	wanted := make([]json.RawMessage, 0, len(users))
	for _, u := range users {
		value := u.Credentials[typ]
		valid := len(value) >= 16 && len(value) <= 256
		if typ == "vless" {
			valid = userID.MatchString(value)
		}
		if !valid || !userID.MatchString(u.ID) || names[u.ID] || secrets[value] {
			return nil, errors.New("下发用户的接入凭据无效")
		}
		names[u.ID], secrets[value] = true, true
		entry := map[string]string{"name": u.ID, field: value}
		if typ == "vless" && a.Config.BoxFlow != "" {
			entry["flow"] = a.Config.BoxFlow
		}
		b, _ := json.Marshal(entry)
		wanted = append(wanted, b)
		nextOwned[tag+"/"+u.ID] = core.Digest(value)
	}
	entries := make([]json.RawMessage, 0, len(previous)+len(wanted))
	for _, raw := range previous {
		var entry inboundIdentity
		if json.Unmarshal(raw, &entry) != nil {
			return nil, errors.New("现有入站用户无法读取")
		}
		value := entry.Password
		if typ == "vless" {
			value = strings.ToLower(entry.UUID)
		}
		if digest, ok := owned[tag+"/"+entry.Name]; ok && digest == core.Digest(value) {
			removed[entry.Name] = true
			continue
		}
		// Only an exact credential and flow match can transfer an existing user
		// to the manager during an explicitly opted-in first application.
		if adopt && secrets[value] && (typ != "vless" || entry.Flow == a.Config.BoxFlow) {
			removed[entry.Name] = true
			continue
		}
		if names[entry.Name] || secrets[value] {
			return nil, errors.New("下发用户与本地用户冲突，已保留原配置")
		}
		if entry.Name != "" {
			preserved[entry.Name] = true
		}
		entries = append(entries, raw)
	}
	return append(entries, wanted...), nil
}
