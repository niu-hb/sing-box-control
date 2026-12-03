package server

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

var inboundTag = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)

func endpointFromForm(form url.Values) (subscription.Endpoint, error) {
	var e subscription.Endpoint
	e.ID, e.Tag, e.Protocol = form.Get("endpoint"), strings.TrimSpace(form.Get("tag")), form.Get("protocol")
	host, ok := subscription.Address(form.Get("host"))
	port, err := strconv.ParseUint(form.Get("port"), 10, 16)
	tlsName, tlsOK := subscription.Address(form.Get("tls_name"))
	if !ok || err != nil || port == 0 || !tlsOK || !inboundTag.MatchString(e.Tag) {
		return e, errors.New("请填写有效的入站标签、地址、端口和 TLS 名称")
	}
	e.Server, e.Port, e.TLS.ServerName = host, uint16(port), tlsName
	e.Published = form.Get("published") == "on"
	switch e.Protocol {
	case "vless":
		e.Flow = form.Get("flow")
		if e.Flow != "" && e.Flow != "xtls-rprx-vision" {
			return e, errors.New("无效 VLESS flow")
		}
		public, short := form.Get("reality_key"), form.Get("reality_short_id")
		if public != "" {
			key, err := base64.RawURLEncoding.DecodeString(public)
			_, hexErr := hex.DecodeString(short)
			if err != nil || len(key) != 32 || hexErr != nil || len(short) > 16 {
				return e, errors.New("Reality 参数无效")
			}
			e.TLS.Reality = &subscription.Reality{PublicKey: public, ShortID: short}
		} else if short != "" {
			return e, errors.New("请同时填写 Reality 公钥")
		}
	case "hysteria2":
		if secret := form.Get("obfs_password"); secret != "" {
			if len(secret) < 4 || len(secret) > 256 {
				return e, errors.New("混淆密码过长")
			}
			e.Obfs = &subscription.Obfuscation{Type: "salamander", Password: secret}
		}
	case "anytls":
	default:
		return e, errors.New("不支持的协议")
	}
	return e, nil
}

func (s *Server) saveEndpoint(m *Model, n *Node, form url.Values, act string) error {
	id := form.Get("endpoint")
	index := -1
	for i, e := range n.Endpoints {
		if e.ID == id {
			index = i
			break
		}
	}
	if id != "" && index < 0 {
		return errors.New("协议节点不存在")
	}
	if act == "endpoint-remove" {
		if index < 0 {
			return errors.New("协议节点不存在")
		}
		n.Endpoints = append(n.Endpoints[:index], n.Endpoints[index+1:]...)
	} else {
		e, err := endpointFromForm(form)
		if err != nil {
			return err
		}
		if e.Obfs != nil {
			encrypted, err := s.sealCredential(e.Obfs.Password)
			if err != nil {
				return err
			}
			e.Obfs.Password = encrypted
		} else if index >= 0 && e.Protocol == "hysteria2" && form.Get("clear_obfs") != "on" {
			e.Obfs = n.Endpoints[index].Obfs
		}
		for _, other := range n.Endpoints {
			if other.ID != id && other.Tag == e.Tag {
				return errors.New("同一主机的入站标签不能重复")
			}
		}
		if index < 0 {
			if len(n.Endpoints) >= 32 {
				return errors.New("该主机的协议节点数量已达上限")
			}
			e.ID = core.UUID()
			n.Endpoints = append(n.Endpoints, e)
		} else {
			old := n.Endpoints[index]
			if old.Tag != e.Tag || old.Protocol != e.Protocol || old.Server != e.Server || old.Port != e.Port || old.Flow != e.Flow || !reflect.DeepEqual(old.TLS, e.TLS) || !reflect.DeepEqual(old.Obfs, e.Obfs) {
				for id, u := range m.Users {
					delete(u.Confirmed, e.ID)
					m.Users[id] = u
				}
			}
			n.Endpoints[index] = e
		}
	}
	m.Revision++
	n.DesiredRevision = m.Revision
	m.log("更新主机协议节点 " + n.Name)
	return nil
}

func (s *Server) confirmEndpoint(m Model, u *User, id string) error {
	for _, host := range u.Nodes {
		n := m.Nodes[host]
		for _, e := range n.Endpoints {
			if e.ID != id {
				continue
			}
			if n.Revoked || !n.MonitoringOnly {
				return errors.New("仅可人工确认在线配置为只监控的主机")
			}
			if u.Confirmed == nil {
				u.Confirmed = map[string]uint64{}
			}
			u.Confirmed[id] = u.CredentialRevision
			return nil
		}
	}
	return errors.New("协议节点未分配给该用户")
}
