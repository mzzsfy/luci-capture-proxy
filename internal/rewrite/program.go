package rewrite

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
)

// Program 是经过校验和预编译的只读规则集，可被并发复用。
type Program struct {
	enabled bool
	rules   []compiledRule
}

type compiledRule struct {
	rule      RequestRule
	host      *domain.Pattern
	path      *textMatcher
	body      *textMatcher
	query     []compiledField
	headers   []compiledField
	methods   map[string]struct{}
	bodyValue []byte
	bodyJSON  any
}

type textMatcher struct {
	mode       string
	value      string
	raw        []byte
	ignoreCase bool
	regexp     *regexp.Regexp
}

type compiledField struct {
	name  string
	match textMatcher
}

// Compile 校验并编译规则集；关闭总开关时仍校验规则，但不会执行。
func Compile(settings RequestModification) (*Program, error) {
	if err := Validate(settings); err != nil {
		return nil, err
	}
	program := &Program{enabled: settings.Enabled, rules: make([]compiledRule, 0, len(settings.Rules))}
	for _, rule := range settings.Rules {
		compiled, err := compileRule(rule)
		if err != nil {
			return nil, err
		}
		program.rules = append(program.rules, compiled)
	}
	return program, nil
}

func compileRule(rule RequestRule) (compiledRule, error) {
	out := compiledRule{
		rule:    cloneRule(rule),
		methods: make(map[string]struct{}, len(rule.Match.Methods)),
	}
	if rule.Match.Host != "" {
		pattern, err := domain.ParsePattern(rule.Match.Host)
		if err != nil {
			return compiledRule{}, fmt.Errorf("请求修改规则 %s: %w", rule.ID, err)
		}
		out.host = &pattern
	}
	var err error
	if rule.Match.Path != nil {
		out.path, err = compileText(*rule.Match.Path)
		if err != nil {
			return compiledRule{}, fmt.Errorf("请求修改规则 %s 路径条件: %w", rule.ID, err)
		}
	}
	if rule.Match.Body != nil {
		out.body, err = compileText(*rule.Match.Body)
		if err != nil {
			return compiledRule{}, fmt.Errorf("请求修改规则 %s 正文条件: %w", rule.ID, err)
		}
	}
	if rule.Action.Body != nil {
		switch rule.Action.Body.Mode {
		case BodyReplace:
			out.bodyValue = []byte(rule.Action.Body.Value)
		case BodyJSONMerge:
			patch, ok := decodeJSONValue([]byte(rule.Action.Body.Value))
			if !ok {
				return compiledRule{}, fmt.Errorf("请求修改规则 %s JSON 合并补丁非法", rule.ID)
			}
			out.bodyJSON = patch
		}
	}
	for _, method := range rule.Match.Methods {
		out.methods[method] = struct{}{}
	}
	for _, item := range rule.Match.Query {
		matcher, err := compileText(TextMatch{Mode: item.Mode, Value: item.Value, IgnoreCase: item.IgnoreCase})
		if err != nil {
			return compiledRule{}, err
		}
		out.query = append(out.query, compiledField{name: item.Name, match: *matcher})
	}
	for _, item := range rule.Match.Headers {
		matcher, err := compileText(TextMatch{Mode: item.Mode, Value: item.Value, IgnoreCase: item.IgnoreCase})
		if err != nil {
			return compiledRule{}, err
		}
		out.headers = append(out.headers, compiledField{name: item.Name, match: *matcher})
	}
	return out, nil
}

func compileText(match TextMatch) (*textMatcher, error) {
	matcher := &textMatcher{mode: match.Mode, value: match.Value, raw: []byte(match.Value), ignoreCase: match.IgnoreCase}
	if matcher.ignoreCase {
		matcher.value = strings.ToLower(matcher.value)
	}
	if matcher.mode == MatchRegex {
		compiled, err := compileRegexp(match.Value, match.IgnoreCase)
		if err != nil {
			return nil, fmt.Errorf("正则表达式非法")
		}
		matcher.regexp = compiled
	}
	return matcher, nil
}

func (m textMatcher) matchesBytes(value []byte) bool {
	if m.ignoreCase {
		return m.matches(string(value))
	}
	switch m.mode {
	case MatchExact:
		return bytes.Equal(value, m.raw)
	case MatchContains:
		return bytes.Contains(value, m.raw)
	case MatchPrefix:
		return bytes.HasPrefix(value, m.raw)
	case MatchSuffix:
		return bytes.HasSuffix(value, m.raw)
	case MatchRegex:
		return m.regexp != nil && m.regexp.Match(value)
	default:
		return false
	}
}

func compileRegexp(value string, ignoreCase bool) (*regexp.Regexp, error) {
	if ignoreCase {
		value = "(?i)" + value
	}
	return regexp.Compile(value)
}

func (m textMatcher) matches(value string) bool {
	if m.ignoreCase {
		value = strings.ToLower(value)
	}
	switch m.mode {
	case MatchExact:
		return value == m.value
	case MatchContains:
		return strings.Contains(value, m.value)
	case MatchPrefix:
		return strings.HasPrefix(value, m.value)
	case MatchSuffix:
		return strings.HasSuffix(value, m.value)
	case MatchRegex:
		return m.regexp != nil && m.regexp.MatchString(value)
	default:
		return false
	}
}

func (m textMatcher) matchesAny(values []string, present bool) bool {
	switch m.mode {
	case MatchExists:
		return present
	case MatchAbsent:
		return !present
	}
	if !present {
		return false
	}
	for _, value := range values {
		if m.matches(value) {
			return true
		}
	}
	return false
}
