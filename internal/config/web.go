package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	minWebPasswordRunes    = 8
	maxWebPasswordBytes    = 72
	maxWebUsernameBytes    = 64
	webPasswordRandomBytes = 18
)

func ValidateWebPassword(password string) error {
	if !utf8.ValidString(password) {
		return errors.New("web 密码必须为合法 UTF-8")
	}
	if strings.TrimSpace(password) == "" {
		return errors.New("web 密码不能为空或全为空白")
	}
	if utf8.RuneCountInString(password) < minWebPasswordRunes {
		return fmt.Errorf("web 密码至少需要 %d 个字符", minWebPasswordRunes)
	}
	if len(password) > maxWebPasswordBytes {
		return fmt.Errorf("web 密码不能超过 %d 字节", maxWebPasswordBytes)
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return errors.New("web 密码不能包含控制字符")
		}
	}
	return nil
}

func HashWebPassword(password string) (string, error) {
	if err := ValidateWebPassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("生成 web 密码哈希: %w", err)
	}
	return string(hash), nil
}

func VerifyWebPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func GenerateWebPassword() (string, error) {
	raw := make([]byte, webPasswordRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("生成随机 web 密码: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func parseWebListen(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	host, portText, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("web.listen 必须为 host:port: %q", trimmed)
	}
	if portText == "" || strings.IndexFunc(portText, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return "", fmt.Errorf("web.listen 端口非法: %q", portText)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port > 65535 {
		return "", fmt.Errorf("web.listen 端口非法: %q", portText)
	}
	if host == "" {
		return ":" + strconv.Itoa(port), nil
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", strconv.Itoa(port)), nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("web.listen 主机必须为空、localhost 或 IP 地址: %q", host)
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

func validateWeb(c Config) error {
	if _, err := parseWebListen(c.Web.Listen); err != nil {
		return err
	}
	username := strings.TrimSpace(c.Web.Username)
	if username == "" {
		return errors.New("web.username 不能为空")
	}
	if len(username) > maxWebUsernameBytes {
		return fmt.Errorf("web.username 不能超过 %d 字节", maxWebUsernameBytes)
	}
	if !utf8.ValidString(username) {
		return errors.New("web.username 必须为合法 UTF-8")
	}
	for _, r := range username {
		if unicode.IsControl(r) {
			return errors.New("web.username 不能包含控制字符")
		}
	}
	if c.Web.PasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(c.Web.PasswordHash)); err != nil {
			return fmt.Errorf("web.password_hash 不是有效的 bcrypt 哈希: %w", err)
		}
	}
	return nil
}
