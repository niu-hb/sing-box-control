package server

import (
	"sort"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

const maxPreviewNodes = 24

type policyOutput struct{ Format, Body string }

func (s *Server) validatePolicy(m Model, raw []byte) error {
	_, err := s.previewPolicy(m, raw)
	return err
}

func (s *Server) previewPolicy(m Model, raw []byte) ([]policyOutput, error) {
	policy, err := subscription.Parse(raw)
	if err != nil {
		return nil, err
	}
	// Reject conflicting edits without invalidating subscriptions already published before this check.
	if err := policy.ValidateDomainConflicts(); err != nil {
		return nil, err
	}
	const exampleUUID = "8a16c71c-7399-4614-92f7-474ad5fefa95"
	var items []subscription.PublishedNode
	for _, n := range m.Nodes {
		if n.Archived {
			continue
		}
		for _, e := range n.Endpoints {
			if !e.Published {
				continue
			}
			e.UUID, e.Password = exampleUUID, "validation-placeholder"
			if e.Obfs != nil {
				e.Obfs = &subscription.Obfuscation{Type: e.Obfs.Type, Password: "example"}
			}
			items = append(items, subscription.PublishedNode{Hostname: n.DisplayName(), Endpoint: e})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Hostname+"\x00"+items[i].Tag+"\x00"+items[i].ID <
			items[j].Hostname+"\x00"+items[j].Tag+"\x00"+items[j].ID
	})
	if len(items) > maxPreviewNodes {
		items = items[:maxPreviewNodes]
	}
	if len(items) == 0 {
		items = []subscription.PublishedNode{{Hostname: "格式校验", Endpoint: subscription.Endpoint{
			Tag: "example", Protocol: "vless", Server: "node.example", Port: 443,
			TLS: subscription.TLS{ServerName: "node.example"}, UUID: exampleUUID,
		}}}
	}
	base := core.URL(s.access.Current().PublicURL, "/rulesets/")
	outputs := make([]policyOutput, 0, 3)
	for _, format := range []struct{ Key, Label string }{{"singbox", "sing-box JSON"}, {"clash", "Mihomo / Clash YAML"}, {"base64", "Base64"}} {
		body, _, err := subscription.Render(format.Key, items, policy, base)
		if err != nil {
			return nil, err
		}
		outputs = append(outputs, policyOutput{format.Label, string(body)})
	}
	return outputs, nil
}
