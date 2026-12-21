package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"sing-box-control/internal/core"
)

func credentialCipher(key string) (cipher.AEAD, error) {
	digest := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(digest[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func decode(s string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(s) }

func openCredential(data []byte, key string) ([]byte, error) {
	g, err := credentialCipher(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nil, data, nil)
}

func (s *Server) sealCredential(value string) (string, error) {
	g, err := credentialCipher(s.encryptionKey)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(g.Seal(nil, nil, []byte(value), nil)), nil
}

var proxyProtocols = []string{"vless", "hysteria2"}

func (s *Server) newCredentials(vless string) (map[string]string, error) {
	if vless == "" {
		vless = core.UUID()
	}
	credentials := map[string]string{}
	for _, p := range proxyProtocols {
		plaintext := vless
		if p != "vless" {
			plaintext = core.Token()
		}
		encrypted, err := s.sealCredential(plaintext)
		if err != nil {
			return nil, err
		}
		credentials[p] = encrypted
	}
	return credentials, nil
}

func (s *Server) protocolCredential(u User, protocol string) (string, error) {
	if !slices.Contains(proxyProtocols, protocol) || u.Credentials[protocol] == "" {
		return "", errors.New("用户尚未配置该协议的接入凭据")
	}
	enc, err := decode(u.Credentials[protocol])
	if err != nil {
		return "", err
	}
	value, err := openCredential(enc, s.encryptionKey)
	return string(value), err
}

func (s *Server) desiredCredentials(u User) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range proxyProtocols {
		value, err := s.protocolCredential(u, p)
		if err != nil {
			return nil, err
		}
		out[p] = value
	}
	return out, nil
}

func (s *Server) initialCredentials() (map[string]string, error) {
	cfg := s.config
	if cfg.BootstrapCredentialsFile != "" {
		if cfg.BootstrapUUIDFile != "" {
			return nil, errors.New("choose one bootstrap credential source")
		}
		raw, err := core.ReadSecret(cfg.BootstrapCredentialsFile)
		if err != nil {
			return nil, err
		}
		var input map[string]string
		if json.Unmarshal([]byte(raw), &input) != nil || len(input) != len(proxyProtocols) || !idPattern.MatchString(input["vless"]) {
			return nil, errors.New("invalid bootstrap protocol credentials")
		}
		keys := map[string]string{}
		for _, protocol := range proxyProtocols {
			value := input[protocol]
			if len(value) < 16 || len(value) > 256 {
				return nil, errors.New("invalid bootstrap credential length")
			}
			keys[protocol], err = s.sealCredential(value)
			if err != nil {
				return nil, err
			}
		}
		return keys, nil
	}
	var vless string
	if cfg.BootstrapUUIDFile != "" {
		value, err := core.ReadSecret(cfg.BootstrapUUIDFile)
		if err != nil {
			return nil, err
		}
		if !idPattern.MatchString(value) {
			return nil, errors.New("invalid bootstrap UUID")
		}
		vless = value
	}
	return s.newCredentials(vless)
}
