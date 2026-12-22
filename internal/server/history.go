package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

const (
	userHistoryBucket = "user-policy"
	ruleHistoryBucket = "rules"
	// Labels are stored apart from the snapshots, whose keys stay plain revisions.
	versionLabelBucket = "version-label"
	versionLabelLayout = "20060102-150405"
	displayedVersions  = 20
)

// historyVersion identifies a stored snapshot. Snapshots saved before dated
// labels existed have no label.
type historyVersion struct {
	Revision uint64
	Label    string
}

func (v historyVersion) Title() string {
	if v.Label == "" {
		return fmt.Sprintf("旧版本 %d", v.Revision)
	}
	return v.Label
}

type versionChange struct {
	Title, State   string
	Added, Removed []string
}

type versionComparison struct {
	Version historyVersion
	Problem string
	Changes []versionChange
}

// versionOptions fills a version selector and keeps the compared version selected.
type versionOptions struct {
	Versions []historyVersion
	Selected uint64
}

func revisionKey(revision uint64) string { return fmt.Sprintf("%020d", revision) }

// versionLabelSQL names a snapshot after the UTC time it was saved.
func versionLabelSQL(bucket string, revision uint64, now time.Time) string {
	return core.Put(versionLabelBucket, bucket+"/"+revisionKey(revision), now.UTC().Format(versionLabelLayout))
}

func (s *Server) historyVersions(bucket, filter string) ([]historyVersion, error) {
	var rows []historyVersion
	query := fmt.Sprintf(`SELECT CAST(r.key AS INTEGER) Revision,COALESCE(json_extract(l.value,'$'),'') Label
FROM records r LEFT JOIN records l ON l.bucket=%s AND l.key=%s||r.key
WHERE r.bucket=%s%s ORDER BY r.key DESC LIMIT %d;`,
		core.Quote(versionLabelBucket), core.Quote(bucket+"/"), core.Quote(bucket), filter, displayedVersions)
	err := s.db.Query(query, &rows)
	return rows, err
}

func (s *Server) recentVersions(bucket string) ([]historyVersion, error) {
	return s.historyVersions(bucket, "")
}

func (s *Server) findVersion(bucket, raw string) (historyVersion, error) {
	revision, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return historyVersion{}, errors.New("无效版本")
	}
	rows, err := s.historyVersions(bucket, " AND r.key="+core.Quote(revisionKey(revision)))
	if err != nil {
		return historyVersion{}, err
	}
	if len(rows) == 0 {
		return historyVersion{}, errors.New("历史版本不存在")
	}
	return rows[0], nil
}

type userPolicy struct {
	Enabled bool
	Nodes   []string
}

// same ignores the node order, which carries no meaning.
func (p userPolicy) same(other userPolicy) bool {
	added, removed := listDifference(p.Nodes, other.Nodes)
	return p.Enabled == other.Enabled && len(added)+len(removed) == 0
}

func userPolicies(m Model) map[string]userPolicy {
	users := make(map[string]userPolicy, len(m.Users))
	for id, u := range m.Users {
		users[id] = userPolicy{u.Enabled, slices.Clone(u.Nodes)}
	}
	return users
}

func samePolicies(a, b map[string]userPolicy) bool {
	if len(a) != len(b) {
		return false
	}
	for id, p := range a {
		other, ok := b[id]
		if !ok || !p.same(other) {
			return false
		}
	}
	return true
}

func policySQL(m Model, now time.Time) string {
	return core.Put(userHistoryBucket, revisionKey(m.Revision), userPolicies(m)) +
		versionLabelSQL(userHistoryBucket, m.Revision, now)
}

func (s *Server) userSnapshot(raw string) (historyVersion, map[string]userPolicy, error) {
	version, err := s.findVersion(userHistoryBucket, raw)
	if err != nil {
		return version, nil, err
	}
	var snapshot map[string]userPolicy
	_, err = s.db.Get(userHistoryBucket, revisionKey(version.Revision), &snapshot)
	return version, snapshot, err
}

func (s *Server) revertUsers(m *Model, value string) error {
	version, historical, err := s.userSnapshot(value)
	if err != nil {
		return err
	}
	m.Revision++
	for id, u := range m.Users {
		if u.Archived {
			continue
		}
		policy := historical[id]
		if policy.same(userPolicy{u.Enabled, u.Nodes}) {
			continue
		}
		for _, id := range append(append([]string(nil), u.Nodes...), policy.Nodes...) {
			n, ok := m.Nodes[id]
			if ok {
				n.DesiredRevision = m.Revision
				m.Nodes[id] = n
			}
		}
		u.Enabled, u.Nodes = policy.Enabled, policy.Nodes
		rememberStatsHosts(&u)
		m.Users[id] = u
	}
	m.log("恢复用户分配版本 " + version.Title())
	return nil
}

func enabledLabel(enabled bool) string {
	if enabled {
		return "启用"
	}
	return "停用"
}

func listDifference(current, target []string) (added, removed []string) {
	for _, value := range target {
		if !slices.Contains(current, value) {
			added = append(added, value)
		}
	}
	for _, value := range current {
		if !slices.Contains(target, value) {
			removed = append(removed, value)
		}
	}
	return added, removed
}

func nodeNames(m Model, ids []string) []string {
	names := make([]string, len(ids))
	for i, id := range ids {
		n, ok := m.Nodes[id]
		switch {
		case !ok:
			names[i] = id
		case n.Archived:
			names[i] = n.DisplayName() + statsArchivedNote
		default:
			names[i] = n.DisplayName()
		}
	}
	slices.Sort(names)
	return names
}

// userChanges lists what restoring the snapshot would change, following revertUsers.
func userChanges(m Model, historical map[string]userPolicy) []versionChange {
	var changes []versionChange
	for id, u := range m.Users {
		if u.Archived {
			continue
		}
		policy := historical[id]
		added, removed := listDifference(u.Nodes, policy.Nodes)
		change := versionChange{Title: u.Name, Added: nodeNames(m, added), Removed: nodeNames(m, removed)}
		if u.Enabled != policy.Enabled {
			change.State = enabledLabel(u.Enabled) + " → " + enabledLabel(policy.Enabled)
		}
		if change.State != "" || len(added)+len(removed) != 0 {
			changes = append(changes, change)
		}
	}
	slices.SortFunc(changes, func(a, b versionChange) int { return strings.Compare(a.Title, b.Title) })
	return changes
}

func ruleChanges(current, target subscription.Policy) []versionChange {
	var changes []versionChange
	if current.ProxyGroup != target.ProxyGroup {
		changes = append(changes, versionChange{Title: "代理组名称", State: current.ProxyGroup + " → " + target.ProxyGroup})
	}
	ruleSets := func(p subscription.Policy) []string {
		var sets []string
		for tag, file := range p.Sets {
			sets = append(sets, tag+" · "+file)
		}
		slices.Sort(sets)
		return sets
	}
	for _, list := range []struct {
		title           string
		current, target []string
	}{
		{"强制代理域名", current.ForcedProxyDomains, target.ForcedProxyDomains},
		{"强制直连域名", current.ForcedDirectDomains, target.ForcedDirectDomains},
		{"强制代理网段", current.ForcedProxyCIDRs, target.ForcedProxyCIDRs},
		{"私有网段", current.PrivateCIDRs, target.PrivateCIDRs},
		{"Fake-IP 直连后缀", current.FakeIPDirectSuffixes, target.FakeIPDirectSuffixes},
		{"Fake-IP 直连匹配", current.FakeIPDirectPatterns, target.FakeIPDirectPatterns},
		{"Fake-IP 直连正则", current.FakeIPDirectRegex, target.FakeIPDirectRegex},
		{"规则集", ruleSets(current), ruleSets(target)},
	} {
		added, removed := listDifference(list.current, list.target)
		if len(added)+len(removed) != 0 {
			changes = append(changes, versionChange{Title: list.title, Added: added, Removed: removed})
		}
	}
	return changes
}

// publishedUnchanged reports whether raw has the same effect as the rules in use.
func publishedUnchanged(m Model, raw []byte) bool {
	current, err := effectivePolicy(m)
	if err != nil {
		return false
	}
	target, err := subscription.Parse(raw)
	return err == nil && len(ruleChanges(current, target)) == 0
}

func (s *Server) compareUsers(m Model, raw string) (*versionComparison, error) {
	version, historical, err := s.userSnapshot(raw)
	if errors.Is(err, core.ErrStore) {
		return nil, err
	}
	if err != nil {
		return &versionComparison{Problem: err.Error()}, nil
	}
	return &versionComparison{Version: version, Changes: userChanges(m, historical)}, nil
}

func (s *Server) compareRules(m Model, raw string) (*versionComparison, error) {
	version, err := s.findVersion(ruleHistoryBucket, raw)
	var stored json.RawMessage
	if err == nil {
		_, err = s.db.Get(ruleHistoryBucket, revisionKey(version.Revision), &stored)
	}
	if errors.Is(err, core.ErrStore) {
		return nil, err
	}
	var current, target subscription.Policy
	if err == nil {
		current, err = effectivePolicy(m)
	}
	if err == nil {
		target, err = subscription.Parse(stored)
	}
	if err != nil {
		return &versionComparison{Version: version, Problem: "无法比较所选版本：" + err.Error()}, nil
	}
	return &versionComparison{Version: version, Changes: ruleChanges(current, target)}, nil
}
