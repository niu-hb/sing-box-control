package server

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"regexp"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

var inboundTag = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)

const maxNodeEndpoints = 32

func (s *Server) loadSubscriptionEndpoints() error {
	if s.config.SubscriptionEndpointsFile == "" {
		return nil
	}
	var definitions map[string][]subscription.Endpoint
	if err := core.Load(s.config.SubscriptionEndpointsFile, &definitions); err != nil {
		return fmt.Errorf("读取订阅入口配置: %w", err)
	}
	m, err := model(s.db)
	if err != nil {
		return err
	}
	changed := false
	for id, entries := range definitions {
		node, ok := m.Nodes[id]
		if !ok {
			return fmt.Errorf("订阅入口配置引用了未知节点 %q", id)
		}
		if len(entries) > maxNodeEndpoints {
			return fmt.Errorf("节点 %s 的订阅入口超过上限", id)
		}
		if err := s.prepareEndpoints(node, entries); err != nil {
			return fmt.Errorf("节点 %s 的订阅入口配置无效: %w", id, err)
		}
		if !reflect.DeepEqual(node.Endpoints, entries) {
			node.Endpoints = entries
			m.Nodes[id] = node
			m.log("从主机配置更新订阅入口 " + node.DisplayName())
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.db.Write(modelSQL(m))
}

func (s *Server) prepareEndpoints(node Node, entries []subscription.Endpoint) error {
	existing := make(map[string]subscription.Endpoint, len(node.Endpoints))
	for _, entry := range node.Endpoints {
		existing[entry.Tag] = entry
	}
	seen := make(map[string]bool, len(entries))
	for i := range entries {
		entry := &entries[i]
		if err := validateEndpoint(entry); err != nil {
			return err
		}
		if seen[entry.Tag] {
			return errors.New("同一主机的入站标签不能重复")
		}
		seen[entry.Tag] = true
		old := existing[entry.Tag]
		entry.ID = old.ID
		if entry.ID == "" {
			entry.ID = core.UUID()
		}
		if entry.Obfs != nil {
			if err := s.sealEndpointObfuscation(entry, old); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) sealEndpointObfuscation(entry *subscription.Endpoint, old subscription.Endpoint) error {
	if old.Obfs != nil && old.Obfs.Type == entry.Obfs.Type {
		raw, err := decode(old.Obfs.Password)
		if err == nil {
			plain, err := openCredential(raw, s.encryptionKey)
			if err == nil && string(plain) == entry.Obfs.Password {
				entry.Obfs.Password = old.Obfs.Password
				return nil
			}
		}
	}
	sealed, err := s.sealCredential(entry.Obfs.Password)
	if err != nil {
		return err
	}
	entry.Obfs.Password = sealed
	return nil
}

func validateEndpoint(e *subscription.Endpoint) error {
	host, hostOK := subscription.Address(e.Server)
	tlsName, tlsOK := subscription.Address(e.TLS.ServerName)
	if !hostOK || !tlsOK || e.Port == 0 || !inboundTag.MatchString(e.Tag) {
		return errors.New("请配置有效的入站标签、地址、端口和 TLS 名称")
	}
	if e.ID != "" || e.UUID != "" || e.Password != "" {
		return errors.New("订阅入口由系统分配 ID，用户认证应在用户页面管理")
	}
	e.Server, e.TLS.ServerName = host, tlsName
	if e.Flow != "" && (e.Protocol != "vless" || e.Flow != "xtls-rprx-vision") {
		return errors.New("无效 VLESS flow")
	}
	if reality := e.TLS.Reality; reality != nil {
		key, err := base64.RawURLEncoding.DecodeString(reality.PublicKey)
		_, shortErr := hex.DecodeString(reality.ShortID)
		if e.Protocol != "vless" || err != nil || len(key) != 32 || shortErr != nil || len(reality.ShortID) > 16 {
			return errors.New("Reality 参数无效")
		}
	}
	if obfs := e.Obfs; obfs != nil && (e.Protocol != "hysteria2" || obfs.Type != "salamander" || len(obfs.Password) < 4 || len(obfs.Password) > 256) {
		return errors.New("Hysteria2 混淆参数无效")
	}
	switch e.Protocol {
	case "vless", "hysteria2", "anytls":
		return nil
	default:
		return errors.New("不支持的协议")
	}
}
