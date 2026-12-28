package domain

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

type Kind string

const (
	Exact    Kind = "exact"
	Wildcard Kind = "wildcard"
	Suffix   Kind = "suffix"
)

const (
	rankExact    = 3
	rankWildcard = 2
	rankSuffix   = 1
	maxHostLen   = 253
)

var (
	asciiLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	lookupIDNA = idna.New(idna.MapForLookup(), idna.StrictDomainName(true), idna.Transitional(false), idna.BidiRule())
	errNotHost = errors.New("不是合法主机名")
	errNotIP   = errors.New("不是合法 IP 地址")
)

type Pattern struct {
	Kind  Kind
	Value string
}

func ParsePattern(input string) (Pattern, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return Pattern{}, errors.New("域名模式为空")
	}
	kind := Exact
	value := raw
	switch {
	case strings.HasPrefix(raw, "*."):
		kind = Wildcard
		value = strings.TrimPrefix(raw, "*.")
	case strings.HasPrefix(raw, "."):
		kind = Suffix
		value = strings.TrimPrefix(raw, ".")
	case strings.Contains(raw, "*"):
		return Pattern{}, fmt.Errorf("通配符位置非法: %q", input)
	}
	if strings.ContainsAny(value, "*/:[]") {
		return Pattern{}, fmt.Errorf("域名模式包含非法字符: %q", input)
	}
	host, err := NormalizeHost(value)
	if err != nil {
		return Pattern{}, fmt.Errorf("域名模式 %q: %w", input, err)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return Pattern{}, fmt.Errorf("域名模式不能是 IP 地址: %q", input)
	}
	return Pattern{Kind: kind, Value: host}, nil
}

func (p Pattern) String() string {
	switch p.Kind {
	case Wildcard:
		return "*." + p.Value
	case Suffix:
		return "." + p.Value
	default:
		return p.Value
	}
}

func (p Pattern) Match(host string) bool {
	normalized, err := NormalizeHost(host)
	if err != nil {
		return false
	}
	if _, err := netip.ParseAddr(normalized); err == nil {
		return false
	}
	switch p.Kind {
	case Exact:
		return normalized == p.Value
	case Wildcard:
		return strings.HasSuffix(normalized, "."+p.Value)
	case Suffix:
		return normalized == p.Value || strings.HasSuffix(normalized, "."+p.Value)
	default:
		return false
	}
}

func (p Pattern) SpecificityLabels() int {
	return strings.Count(p.Value, ".") + 1
}

func (p Pattern) KindRank() int {
	switch p.Kind {
	case Exact:
		return rankExact
	case Wildcard:
		return rankWildcard
	case Suffix:
		return rankSuffix
	default:
		return 0
	}
}

func NormalizeHost(input string) (string, error) {
	name := strings.TrimSpace(input)
	if name == "" {
		return "", fmt.Errorf("%w: 空主机名", errNotHost)
	}
	if strings.ContainsAny(name, " /\\*[]") {
		return "", fmt.Errorf("%w: %q", errNotHost, input)
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || strings.HasSuffix(name, "..") {
		return "", fmt.Errorf("%w: %q", errNotHost, input)
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("%w: %q", errNotHost, input)
		}
		return addr.String(), nil
	}
	ascii, err := lookupIDNA.ToASCII(name)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %v", errNotHost, input, err)
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if len(ascii) == 0 || len(ascii) > maxHostLen {
		return "", fmt.Errorf("%w: %q", errNotHost, input)
	}
	for _, label := range strings.Split(ascii, ".") {
		if !asciiLabel.MatchString(label) {
			return "", fmt.Errorf("%w: %q", errNotHost, input)
		}
	}
	return ascii, nil
}

func NormalizeAuthority(input string) (string, string, error) {
	authority := strings.TrimSpace(input)
	if authority == "" {
		return "", "", errors.New("authority 为空")
	}
	var host, port string
	if strings.Contains(authority, ":") {
		if strings.HasPrefix(authority, "[") || strings.Count(authority, ":") == 1 {
			parsedHost, parsedPort, err := net.SplitHostPort(authority)
			if err != nil {
				return "", "", fmt.Errorf("authority %q: %w", input, err)
			}
			host, port = parsedHost, parsedPort
			if port == "" {
				return "", "", fmt.Errorf("authority %q 缺少端口", input)
			}
			portNumber, err := strconv.Atoi(port)
			if err != nil || portNumber <= 0 || portNumber > 65535 {
				return "", "", fmt.Errorf("authority %q 端口非法", input)
			}
			port = strconv.Itoa(portNumber)
		} else {
			host = authority
		}
	} else {
		host = authority
	}
	normalized, err := NormalizeHost(host)
	if err != nil {
		return "", "", fmt.Errorf("authority %q: %w", input, err)
	}
	return normalized, port, nil
}
