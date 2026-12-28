package upstream

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
)

const (
	socks5Version           = 0x05
	socks5AuthVersion       = 0x01
	socks5CmdConnect        = 0x01
	socks5Reserved          = 0x00
	socks5MethodNoAuth      = 0x00
	socks5MethodUserPass    = 0x02
	socks5MethodNoAccept    = 0xff
	socks5AtypIPv4          = 0x01
	socks5AtypDomain        = 0x03
	socks5AtypIPv6          = 0x04
	socks5Succeeded         = 0x00
	socks5UserPassSucceeded = 0x00
	maxCredentialLen        = 0xff
	maxDomainLen            = 0xff
)

var socks5ReplyMessages = map[byte]string{
	0x01: "常规失败",
	0x02: "规则禁止",
	0x03: "网络不可达",
	0x04: "主机不可达",
	0x05: "连接被拒绝",
	0x06: "TTL 过期",
	0x07: "命令不支持",
	0x08: "地址类型不支持",
}

func establishSOCKS5Tunnel(conn net.Conn, settings proxySettings, targetHost string, targetPort int) (net.Conn, error) {
	if err := socks5Negotiate(conn, settings); err != nil {
		return nil, err
	}
	if err := socks5Connect(conn, settings, targetHost, targetPort); err != nil {
		return nil, err
	}
	return conn, nil
}

func socks5Negotiate(conn net.Conn, settings proxySettings) error {
	methods := []byte{socks5MethodNoAuth}
	if settings.credentials.present() {
		methods = append(methods, socks5MethodUserPass)
	}
	greeting := make([]byte, 0, 2+len(methods))
	greeting = append(greeting, socks5Version, byte(len(methods)))
	greeting = append(greeting, methods...)
	if err := writeFull(conn, greeting); err != nil {
		return socks5Error(settings, "发送认证方法失败", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return socks5Error(settings, "读取认证方法响应失败", err)
	}
	if reply[0] != socks5Version {
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 返回了错误版本 %d", settings.address(), reply[0]),
		}
	}
	switch reply[1] {
	case socks5MethodNoAuth:
		return nil
	case socks5MethodUserPass:
		if !settings.credentials.present() {
			return &Error{
				Kind: KindSOCKS5Handshake,
				Err:  fmt.Errorf("SOCKS5 代理 %s 要求用户名密码认证，但未配置凭据", settings.address()),
			}
		}
		return socks5UserPassAuth(conn, settings)
	case socks5MethodNoAccept:
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 不接受可用认证方法", settings.address()),
		}
	default:
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 选择了未提供的认证方法 %d", settings.address(), reply[1]),
		}
	}
}

func socks5UserPassAuth(conn net.Conn, settings proxySettings) error {
	username := []byte(settings.username)
	password := []byte(settings.password)
	request := make([]byte, 0, 3+len(username)+len(password))
	request = append(request, socks5AuthVersion, byte(len(username)))
	request = append(request, username...)
	request = append(request, byte(len(password)))
	request = append(request, password...)
	if err := writeFull(conn, request); err != nil {
		return socks5Error(settings, "发送用户名密码认证失败", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return socks5Error(settings, "读取用户名密码认证响应失败", err)
	}
	if reply[0] != socks5AuthVersion {
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 返回了错误的认证版本 %d", settings.address(), reply[0]),
		}
	}
	if reply[1] != socks5UserPassSucceeded {
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 用户名密码认证失败，状态 %d", settings.address(), reply[1]),
		}
	}
	return nil
}

func socks5Connect(conn net.Conn, settings proxySettings, targetHost string, targetPort int) error {
	address, err := socks5Address(targetHost)
	if err != nil {
		return err
	}
	request := make([]byte, 0, 4+len(address))
	request = append(request, socks5Version, socks5CmdConnect, socks5Reserved)
	request = append(request, address...)
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, uint16(targetPort))
	request = append(request, port...)
	if err := writeFull(conn, request); err != nil {
		return socks5Error(settings, "发送 CONNECT 请求失败", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return socks5Error(settings, "读取 CONNECT 响应失败", err)
	}
	if head[0] != socks5Version {
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 返回了错误的响应版本 %d", settings.address(), head[0]),
		}
	}
	if head[1] != socks5Succeeded {
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 代理 %s 拒绝 CONNECT 目标 %s:%d: %s", settings.address(), targetHost, targetPort, socks5ReplyText(head[1])),
		}
	}
	if err := drainSocks5BindAddress(conn, head[3]); err != nil {
		return socks5Error(settings, "读取 CONNECT 绑定地址失败", err)
	}
	return nil
}

func socks5Address(host string) ([]byte, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			raw := addr.As4()
			return append([]byte{socks5AtypIPv4}, raw[:]...), nil
		}
		raw := addr.As16()
		return append([]byte{socks5AtypIPv6}, raw[:]...), nil
	}
	if len(host) > maxDomainLen {
		return nil, &Error{
			Kind: KindInvalidTarget,
			Err:  fmt.Errorf("SOCKS5 目标域名超过长度上限: %d", len(host)),
		}
	}
	address := make([]byte, 0, 2+len(host))
	address = append(address, socks5AtypDomain, byte(len(host)))
	address = append(address, host...)
	return address, nil
}

func drainSocks5BindAddress(conn net.Conn, atyp byte) error {
	length := 0
	switch atyp {
	case socks5AtypIPv4:
		length = net.IPv4len
	case socks5AtypIPv6:
		length = net.IPv6len
	case socks5AtypDomain:
		size := make([]byte, 1)
		if _, err := io.ReadFull(conn, size); err != nil {
			return err
		}
		length = int(size[0])
	default:
		return &Error{
			Kind: KindSOCKS5Handshake,
			Err:  fmt.Errorf("SOCKS5 响应地址类型非法: %d", atyp),
		}
	}
	// 绑定地址后紧跟端口。
	bind := make([]byte, length+2)
	_, err := io.ReadFull(conn, bind)
	return err
}

func socks5ReplyText(code byte) string {
	if text, ok := socks5ReplyMessages[code]; ok {
		return fmt.Sprintf("%s (%d)", text, code)
	}
	return fmt.Sprintf("未知失败码 %d", code)
}

func socks5Error(settings proxySettings, action string, err error) *Error {
	return &Error{
		Kind: KindSOCKS5Handshake,
		Err:  fmt.Errorf("SOCKS5 代理 %s %s: %w", settings.address(), action, err),
	}
}
