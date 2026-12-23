package server

import (
	"errors"
	"log"
	"net/http"

	"github.com/skip2/go-qrcode"

	"sing-box-control/internal/core"
)

const subscriptionQRSize = 256

func (s *Server) subscriptionURL(u User) (string, error) {
	encoded, err := decode(u.SubscriptionCiphertext)
	if err != nil {
		return "", err
	}
	token, err := openCredential(encoded, s.encryptionKey)
	if err != nil || !same(core.Digest(string(token)), u.SubscriptionHash) {
		return "", errors.New("订阅链接无法读取")
	}
	return s.subscriptionAddress(string(token)), nil
}

func (s *Server) subscriptionAddress(token string) string {
	t := s.access.Current()
	return core.URL(t.PublicURL, t.SubscriptionPath+token)
}

func (s *Server) subscriptionQR(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticated(r); !ok {
		http.Error(w, "请登录", http.StatusUnauthorized)
		return
	}
	m, err := model(s.db)
	if err != nil {
		http.Error(w, "服务暂不可用", http.StatusServiceUnavailable)
		return
	}
	user, ok := m.Users[r.PathValue("id")]
	if !ok || user.Archived || user.SubscriptionCiphertext == "" {
		http.NotFound(w, r)
		return
	}
	address, err := s.subscriptionURL(user)
	if err != nil {
		http.Error(w, "订阅链接无法读取", http.StatusServiceUnavailable)
		return
	}
	data, err := qrcode.Encode(address, qrcode.Medium, subscriptionQRSize)
	if err != nil {
		http.Error(w, "无法生成二维码", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	if _, err := w.Write(data); err != nil {
		log.Print("subscription QR response failed")
	}
}
