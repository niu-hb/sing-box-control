package core

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
)

const iterations = 600000
const passwordScheme = "pbkdf2-sha256-600000"

func key(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, iterations, 32)
}

func HashPassword(password string) (string, error) {
	if len(password) < 12 || len(password) > 256 {
		return "", errors.New("password must contain 12–256 bytes")
	}
	salt := random(16)
	derived, err := key(password, salt)
	if err != nil {
		return "", err
	}
	return passwordScheme + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derived), nil
}

func VerifyPassword(encoded, password string) bool {
	p := strings.Split(encoded, "$")
	if len(p) != 3 || p[0] != passwordScheme || len(password) > 256 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(p[1])
	if err != nil || len(salt) != 16 {
		return false
	}
	digest, err := base64.RawStdEncoding.DecodeString(p[2])
	if err != nil || len(digest) != 32 {
		return false
	}
	actual, err := key(password, salt)
	return err == nil && subtle.ConstantTimeCompare(actual, digest) == 1
}
