// Package rewrite 定义请求修改规则、校验规则并把规则应用到出站 HTTP 请求。
package rewrite

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/httpmedia"
)

const (
	// MaxBodyBytes 是规则读取或替换请求正文时的内存上限。
	MaxBodyBytes = 1 << 20
	// MaxRules 限制单份配置的规则数量。
	MaxRules = 256
	// MaxRuleNameBytes 限制规则名称长度。
	MaxRuleNameBytes = 128
)

const (
	MatchExact    = "exact"
	MatchContains = "contains"
	MatchPrefix   = "prefix"
	MatchSuffix   = "suffix"
	MatchRegex    = "regex"
	MatchExists   = "exists"
	MatchAbsent   = "absent"
)

const (
	ActionSet    = "set"
	ActionAdd    = "add"
	ActionRemove = "remove"
)

const (
	BodyReplace   = "replace"
	BodyJSONMerge = "json_merge"
	BodyForm      = "form"
)

const (
	OutcomeApplied  = "applied"
	OutcomeNoChange = "no_change"
	OutcomeSkipped  = "skipped"
)

// RequestModification 是请求修改功能的总开关和有序规则集。
type RequestModification struct {
	Enabled bool          `json:"enabled"`
	Rules   []RequestRule `json:"rules"`
}

// RequestRule 按数组顺序匹配和执行。
type RequestRule struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Enabled bool              `json:"enabled"`
	Match   RequestRuleMatch  `json:"match"`
	Action  RequestRuleAction `json:"action"`
}

// RequestRuleMatch 描述规则生效条件，所有条件必须同时满足。
type RequestRuleMatch struct {
	DeviceMAC string        `json:"device_mac,omitempty"`
	Host      string        `json:"host,omitempty"`
	Methods   []string      `json:"methods,omitempty"`
	Path      *TextMatch    `json:"path,omitempty"`
	Query     []QueryMatch  `json:"query,omitempty"`
	Headers   []HeaderMatch `json:"headers,omitempty"`
	Body      *TextMatch    `json:"body,omitempty"`
}

// TextMatch 描述文本匹配条件。
type TextMatch struct {
	Mode       string `json:"mode"`
	Value      string `json:"value,omitempty"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
}

// HeaderMatch 描述请求头匹配条件。
type HeaderMatch struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	Value      string `json:"value,omitempty"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
}

// QueryMatch 描述查询参数匹配条件。
type QueryMatch struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	Value      string `json:"value,omitempty"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
}

// RequestRuleAction 描述修改动作；字段按固定阶段顺序执行。
type RequestRuleAction struct {
	Method  string         `json:"method,omitempty"`
	Host    string         `json:"host,omitempty"`
	Path    string         `json:"path,omitempty"`
	Query   []QueryAction  `json:"query,omitempty"`
	Headers []HeaderAction `json:"headers,omitempty"`
	Cookies []CookieAction `json:"cookies,omitempty"`
	Body    *BodyAction    `json:"body,omitempty"`
}

// QueryAction 修改查询参数，set 覆盖同名参数，add 追加，remove 删除同名参数。
type QueryAction struct {
	Op    string `json:"op"`
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// HeaderAction 修改请求头，set 覆盖同名头，add 追加值，remove 删除同名头。
type HeaderAction struct {
	Op    string `json:"op"`
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// CookieAction 修改 Cookie 请求头中的指定项，set 覆盖同名项，add 追加，remove 删除。
type CookieAction struct {
	Op    string `json:"op"`
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// BodyAction 修改请求正文。
type BodyAction struct {
	Mode        string       `json:"mode"`
	Value       string       `json:"value,omitempty"`
	ContentType string       `json:"content_type,omitempty"`
	Form        []FormAction `json:"form,omitempty"`
}

// FormAction 修改 application/x-www-form-urlencoded 正文中的字段。
type FormAction struct {
	Op    string `json:"op"`
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// Clone 深拷贝规则集，避免运行期修改共享配置。
func (s RequestModification) Clone() RequestModification {
	out := RequestModification{Enabled: s.Enabled, Rules: make([]RequestRule, len(s.Rules))}
	for i, rule := range s.Rules {
		out.Rules[i] = cloneRule(rule)
	}
	return out
}

func cloneRule(rule RequestRule) RequestRule {
	out := rule
	out.Match.Methods = append([]string(nil), rule.Match.Methods...)
	out.Match.Query = append([]QueryMatch(nil), rule.Match.Query...)
	out.Match.Headers = append([]HeaderMatch(nil), rule.Match.Headers...)
	if rule.Match.Path != nil {
		value := *rule.Match.Path
		out.Match.Path = &value
	}
	if rule.Match.Body != nil {
		value := *rule.Match.Body
		out.Match.Body = &value
	}
	out.Action.Query = append([]QueryAction(nil), rule.Action.Query...)
	out.Action.Headers = append([]HeaderAction(nil), rule.Action.Headers...)
	out.Action.Cookies = append([]CookieAction(nil), rule.Action.Cookies...)
	if rule.Action.Body != nil {
		value := *rule.Action.Body
		value.Form = append([]FormAction(nil), rule.Action.Body.Form...)
		out.Action.Body = &value
	}
	return out
}

var (
	ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	tokenPattern  = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
)

var protectedHeaderNames = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"transfer-encoding":   {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-connection":    {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"upgrade":             {},
	"content-encoding":    {},
}

// Normalize 归一化规则集；错误信息不包含字段值。
func Normalize(settings *RequestModification) error {
	if settings == nil {
		return nil
	}
	for i := range settings.Rules {
		rule := &settings.Rules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		rule.Name = strings.TrimSpace(rule.Name)
		rule.Match.DeviceMAC = strings.TrimSpace(rule.Match.DeviceMAC)
		if rule.Match.DeviceMAC != "" {
			mac, err := normalizeMAC(rule.Match.DeviceMAC)
			if err != nil {
				return fmt.Errorf("规则 %s 的设备 MAC 非法", ruleLabel(rule))
			}
			rule.Match.DeviceMAC = mac
		}
		rule.Match.Host = strings.TrimSpace(rule.Match.Host)
		if rule.Match.Host != "" {
			pattern, err := domain.ParsePattern(rule.Match.Host)
			if err != nil {
				return fmt.Errorf("规则 %s 的域名模式非法", ruleLabel(rule))
			}
			rule.Match.Host = pattern.String()
		}
		rule.Match.Methods = normalizeMethods(rule.Match.Methods)
		if rule.Match.Path != nil {
			normalizeTextMatch(rule.Match.Path, false)
		}
		if rule.Match.Body != nil {
			normalizeTextMatch(rule.Match.Body, false)
		}
		for j := range rule.Match.Query {
			match := &rule.Match.Query[j]
			match.Name = strings.TrimSpace(match.Name)
			normalizeFieldMatch(&match.Mode, &match.Value)
		}
		for j := range rule.Match.Headers {
			match := &rule.Match.Headers[j]
			match.Name = http.CanonicalHeaderKey(strings.TrimSpace(match.Name))
			normalizeFieldMatch(&match.Mode, &match.Value)
		}

		action := &rule.Action
		action.Method = strings.ToUpper(strings.TrimSpace(action.Method))
		action.Host = strings.TrimSpace(action.Host)
		if action.Host != "" {
			host, err := domain.NormalizeHost(action.Host)
			if err != nil {
				return fmt.Errorf("规则 %s 的目标 Host 非法", ruleLabel(rule))
			}
			action.Host = host
		}
		for j := range action.Query {
			item := &action.Query[j]
			item.Op = strings.ToLower(strings.TrimSpace(item.Op))
			item.Name = strings.TrimSpace(item.Name)
			if item.Op == ActionRemove {
				item.Value = ""
			}
		}
		for j := range action.Headers {
			item := &action.Headers[j]
			item.Op = strings.ToLower(strings.TrimSpace(item.Op))
			item.Name = http.CanonicalHeaderKey(strings.TrimSpace(item.Name))
			item.Value = strings.TrimSpace(item.Value)
			if item.Op == ActionRemove {
				item.Value = ""
			}
		}
		for j := range action.Cookies {
			item := &action.Cookies[j]
			item.Op = strings.ToLower(strings.TrimSpace(item.Op))
			item.Name = strings.TrimSpace(item.Name)
			item.Value = strings.TrimSpace(item.Value)
			if item.Op == ActionRemove {
				item.Value = ""
			}
		}
		if action.Body != nil {
			body := action.Body
			body.Mode = strings.ToLower(strings.TrimSpace(body.Mode))
			body.ContentType = strings.TrimSpace(body.ContentType)
			for j := range body.Form {
				item := &body.Form[j]
				item.Op = strings.ToLower(strings.TrimSpace(item.Op))
				item.Name = strings.TrimSpace(item.Name)
				if item.Op == ActionRemove {
					item.Value = ""
				}
			}
		}
	}
	return nil
}

func normalizeMethods(methods []string) []string {
	out := make([]string, 0, len(methods))
	seen := make(map[string]struct{}, len(methods))
	for _, method := range methods {
		normalized := strings.ToUpper(strings.TrimSpace(method))
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

func normalizeTextMatch(match *TextMatch, allowFieldModes bool) {
	match.Mode = strings.ToLower(strings.TrimSpace(match.Mode))
	if match.Mode == "" {
		match.Mode = MatchExact
	}
	if allowFieldModes && (match.Mode == MatchExists || match.Mode == MatchAbsent) {
		match.Value = ""
	}
}

func normalizeFieldMatch(mode, value *string) {
	normalized := strings.ToLower(strings.TrimSpace(*mode))
	if normalized == "" {
		normalized = MatchExact
	}
	*mode = normalized
	if normalized == MatchExists || normalized == MatchAbsent {
		*value = ""
	}
}

// Validate 检查规则集的结构、引用和语法。
func Validate(settings RequestModification) error {
	if len(settings.Rules) > MaxRules {
		return fmt.Errorf("请求修改规则不能超过 %d 条", MaxRules)
	}
	seen := make(map[string]struct{}, len(settings.Rules))
	for _, rule := range settings.Rules {
		label := ruleLabel(&rule)
		if !ruleIDPattern.MatchString(rule.ID) {
			return fmt.Errorf("请求修改规则 ID 非法")
		}
		if _, ok := seen[rule.ID]; ok {
			return fmt.Errorf("请求修改规则 ID 重复")
		}
		seen[rule.ID] = struct{}{}
		if rule.Name == "" {
			return fmt.Errorf("请求修改规则 %s 缺少名称", rule.ID)
		}
		if len(rule.Name) > MaxRuleNameBytes {
			return fmt.Errorf("请求修改规则 %s 名称过长", rule.ID)
		}
		if err := validateMatch(rule.Match); err != nil {
			return fmt.Errorf("请求修改规则 %s: %w", label, err)
		}
		if err := validateAction(rule.Action); err != nil {
			return fmt.Errorf("请求修改规则 %s: %w", label, err)
		}
	}
	return nil
}

func validateMatch(match RequestRuleMatch) error {
	if match.Host != "" {
		if _, err := domain.ParsePattern(match.Host); err != nil {
			return fmt.Errorf("域名模式非法")
		}
	}
	for _, method := range match.Methods {
		if !tokenPattern.MatchString(method) {
			return fmt.Errorf("请求方法非法")
		}
	}
	if match.Path != nil {
		if err := validateTextMatch(*match.Path, false); err != nil {
			return fmt.Errorf("路径条件: %w", err)
		}
	}
	if match.Body != nil {
		if err := validateTextMatch(*match.Body, false); err != nil {
			return fmt.Errorf("正文条件: %w", err)
		}
	}
	for _, item := range match.Query {
		if item.Name == "" {
			return fmt.Errorf("查询参数条件缺少名称")
		}
		if err := validateFieldMatch(item.Mode, item.Value, true); err != nil {
			return fmt.Errorf("查询参数条件: %w", err)
		}
	}
	for _, item := range match.Headers {
		if !tokenPattern.MatchString(item.Name) {
			return fmt.Errorf("请求头条件名称非法")
		}
		if _, protected := protectedHeaderMatchNames[strings.ToLower(item.Name)]; protected {
			return fmt.Errorf("请求头条件不能匹配 %s，请使用对应的专用条件", item.Name)
		}
		if err := validateFieldMatch(item.Mode, item.Value, true); err != nil {
			return fmt.Errorf("请求头条件: %w", err)
		}
	}
	return nil
}

var protectedHeaderMatchNames = map[string]struct{}{
	"host":              {},
	"content-length":    {},
	"transfer-encoding": {},
}

func validateTextMatch(match TextMatch, fieldModes bool) error {
	valid := map[string]bool{
		MatchExact: true, MatchContains: true, MatchPrefix: true, MatchSuffix: true, MatchRegex: true,
	}
	if fieldModes {
		valid[MatchExists] = true
		valid[MatchAbsent] = true
	}
	if !valid[match.Mode] {
		return fmt.Errorf("匹配方式非法")
	}
	if match.Mode == MatchExists || match.Mode == MatchAbsent {
		if match.Value != "" {
			return fmt.Errorf("存在性匹配不接受值")
		}
		return nil
	}
	if match.Mode != MatchExact && match.Value == "" {
		return fmt.Errorf("匹配值不能为空")
	}
	if match.Mode == MatchRegex {
		if _, err := compileRegexp(match.Value, match.IgnoreCase); err != nil {
			return fmt.Errorf("正则表达式非法")
		}
	}
	return nil
}

func validateFieldMatch(mode, value string, allowExists bool) error {
	if mode == MatchExists || mode == MatchAbsent {
		if !allowExists {
			return fmt.Errorf("该字段不支持存在性匹配")
		}
		if value != "" {
			return fmt.Errorf("存在性匹配不接受值")
		}
		return nil
	}
	return validateTextMatch(TextMatch{Mode: mode, Value: value}, false)
}

func validateAction(action RequestRuleAction) error {
	if action.Method == "" && action.Host == "" && action.Path == "" &&
		len(action.Query) == 0 && len(action.Headers) == 0 && len(action.Cookies) == 0 && action.Body == nil {
		return fmt.Errorf("至少需要一个修改动作")
	}
	if action.Method != "" && !tokenPattern.MatchString(action.Method) {
		return fmt.Errorf("修改方法非法")
	}
	if action.Host != "" {
		if _, err := domain.NormalizeHost(action.Host); err != nil {
			return fmt.Errorf("目标 Host 非法")
		}
	}
	if action.Path != "" {
		if err := validatePath(action.Path); err != nil {
			return err
		}
	}
	for _, item := range action.Query {
		if !validOp(item.Op) {
			return fmt.Errorf("查询参数动作非法")
		}
		if item.Name == "" || hasControl(item.Name) {
			return fmt.Errorf("查询参数动作名称非法")
		}
		if item.Op == ActionRemove && item.Value != "" {
			return fmt.Errorf("查询参数删除动作不接受值")
		}
		if hasControl(item.Value) {
			return fmt.Errorf("查询参数值包含控制字符")
		}
	}
	for _, item := range action.Headers {
		if !validOp(item.Op) {
			return fmt.Errorf("请求头动作非法")
		}
		if !tokenPattern.MatchString(item.Name) {
			return fmt.Errorf("请求头动作名称非法")
		}
		if _, protected := protectedHeaderNames[strings.ToLower(item.Name)]; protected {
			return fmt.Errorf("请求头 %s 由代理管理，不能作为普通请求头修改", item.Name)
		}
		if item.Op == ActionRemove && item.Value != "" {
			return fmt.Errorf("请求头删除动作不接受值")
		}
		if !validHeaderValue(item.Value) {
			return fmt.Errorf("请求头值包含非法控制字符")
		}
	}
	for _, item := range action.Cookies {
		if !validOp(item.Op) {
			return fmt.Errorf("Cookie 动作非法")
		}
		if !tokenPattern.MatchString(item.Name) {
			return fmt.Errorf("Cookie 名称非法")
		}
		if item.Op == ActionRemove && item.Value != "" {
			return fmt.Errorf("Cookie 删除动作不接受值")
		}
		if !validCookieValue(item.Value) {
			return fmt.Errorf("Cookie 值包含非法字符")
		}
	}
	if action.Body != nil {
		if err := validateBodyAction(*action.Body); err != nil {
			return err
		}
	}
	return nil
}

func validatePath(value string) error {
	if !strings.HasPrefix(value, "/") {
		return fmt.Errorf("路径必须以 / 开头")
	}
	if strings.ContainsAny(value, "?#") || hasControl(value) {
		return fmt.Errorf("路径不能包含查询分隔符、片段或控制字符")
	}
	return nil
}

func validOp(op string) bool {
	return op == ActionSet || op == ActionAdd || op == ActionRemove
}

func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		char := value[i]
		if char == '\t' {
			continue
		}
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}

func hasControl(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}

func validCookieValue(value string) bool {
	for i := 0; i < len(value); i++ {
		char := value[i]
		if char < 0x21 || char > 0x7e || char == '"' || char == ',' || char == ';' || char == '\\' {
			return false
		}
	}
	return true
}

func validateBodyAction(body BodyAction) error {
	switch body.Mode {
	case BodyReplace:
		if len(body.Form) > 0 {
			return fmt.Errorf("正文替换动作不接受表单操作")
		}
		if body.ContentType != "" && !textualContentType(body.ContentType) {
			return fmt.Errorf("正文替换动作只支持文本类 Content-Type")
		}
	case BodyJSONMerge:
		if len(body.Form) > 0 {
			return fmt.Errorf("JSON 合并动作不接受表单操作")
		}
		if body.ContentType != "" && !jsonContentType(body.ContentType) {
			return fmt.Errorf("JSON 合并动作要求 JSON Content-Type")
		}
		if !json.Valid([]byte(body.Value)) {
			return fmt.Errorf("JSON 合并补丁不是合法 JSON")
		}
	case BodyForm:
		if body.Value != "" {
			return fmt.Errorf("表单动作不接受原始正文值")
		}
		if len(body.Form) == 0 {
			return fmt.Errorf("表单动作至少需要一个字段操作")
		}
		if body.ContentType != "" && formContentType(body.ContentType) == false {
			return fmt.Errorf("表单动作要求表单 Content-Type")
		}
		for _, item := range body.Form {
			if !validOp(item.Op) {
				return fmt.Errorf("表单动作非法")
			}
			if item.Name == "" || hasControl(item.Name) || hasControl(item.Value) {
				return fmt.Errorf("表单字段包含控制字符或缺少名称")
			}
			if item.Op == ActionRemove && item.Value != "" {
				return fmt.Errorf("表单删除动作不接受值")
			}
		}
	default:
		return fmt.Errorf("正文修改模式非法")
	}
	if body.ContentType != "" {
		if !validHeaderValue(body.ContentType) {
			return fmt.Errorf("Content-Type 包含控制字符")
		}
		if !httpmedia.Parse(body.ContentType).Valid() {
			return fmt.Errorf("Content-Type 非法")
		}
	}
	return nil
}

func textualContentType(value string) bool {
	media := httpmedia.Parse(value)
	return media.Valid() && media.Textual() && !media.Streaming()
}

func jsonContentType(value string) bool {
	media := httpmedia.Parse(value)
	return media.Valid() && media.Kind == httpmedia.KindJSON && !media.Streaming() && media.CharsetSupported()
}

func formContentType(value string) bool {
	media := httpmedia.Parse(value)
	return media.Valid() && media.Kind == httpmedia.KindForm && !media.Streaming() && media.CharsetSupported()
}

func normalizeMAC(input string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(input))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("非法 MAC")
	}
	allZero := true
	for _, octet := range hw {
		if octet != 0 {
			allZero = false
			break
		}
	}
	if allZero || hw[0]&1 != 0 {
		return "", fmt.Errorf("非法 MAC")
	}
	return hw.String(), nil
}

func ruleLabel(rule *RequestRule) string {
	if rule.ID != "" {
		return rule.ID
	}
	return "未命名"
}
