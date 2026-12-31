package rewrite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/httpmedia"
)

// RuleResult 是单条规则在一次请求中的执行结果。
type RuleResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
	Message string `json:"message,omitempty"`
}

// Result 是应用规则后的可观测结果。
type Result struct {
	Rules         []RuleResult
	Modified      bool
	BodyModified  bool
	EffectiveHost string
	OriginalBody  []byte
}

// Apply 按规则顺序修改请求；关闭总开关或没有有效规则时直接返回原请求。
func (p *Program) Apply(req *http.Request, deviceMAC string) (*http.Request, Result, error) {
	return p.apply(req, deviceMAC, false)
}

// Preview 忽略总开关但保留单条规则的启用状态，供管理端预览使用。
func (p *Program) Preview(req *http.Request, deviceMAC string) (*http.Request, Result, error) {
	return p.apply(req, deviceMAC, true)
}

func (p *Program) apply(req *http.Request, deviceMAC string, ignoreEnabled bool) (*http.Request, Result, error) {
	if req == nil {
		return nil, Result{}, fmt.Errorf("缺少请求")
	}
	host, port, err := domain.NormalizeAuthority(req.Host)
	result := Result{}
	if err != nil {
		return req, result, fmt.Errorf("解析请求 Host 失败")
	}
	result.EffectiveHost = host
	if p == nil || (!p.enabled && !ignoreEnabled) || len(p.rules) == 0 {
		return req, result, nil
	}
	state := newRequestState(req, host, port)
	for i := range p.rules {
		rule := &p.rules[i]
		if !rule.rule.Enabled {
			continue
		}
		matched, skip, err := state.match(req, rule, deviceMAC)
		if err != nil {
			return req, result, err
		}
		if skip != "" {
			result.Rules = append(result.Rules, RuleResult{
				ID: rule.rule.ID, Name: rule.rule.Name, Outcome: OutcomeSkipped, Message: skip,
			})
			continue
		}
		if !matched {
			continue
		}
		outcome, message, err := state.applyRule(req, rule)
		if err != nil {
			return req, result, err
		}
		result.Rules = append(result.Rules, RuleResult{
			ID: rule.rule.ID, Name: rule.rule.Name, Outcome: outcome, Message: message,
		})
	}
	result.EffectiveHost = state.host
	bodyModified := state.body.loaded && !bytes.Equal(state.body.current, state.body.original)
	result.BodyModified = bodyModified
	modified := state.modified(req, bodyModified)
	result.Modified = modified
	if modified && bodyModified {
		result.OriginalBody = append([]byte(nil), state.body.original...)
	}
	if !modified && !state.body.touched {
		return req, result, nil
	}
	out := cloneRequest(req)
	state.writeTo(out)
	return out, result, nil
}

type requestState struct {
	method       string
	host         string
	hostPort     string
	path         string
	rawPath      string
	rawQuery     string
	headers      http.Header
	originalHost string
	body         *bodyState
	mediaRaw     string
	mediaValue   httpmedia.Media
	mediaCached  bool
	parsed       parsedBody
}

type bodyState struct {
	loaded   bool
	tooLarge bool
	touched  bool
	version  uint64
	original []byte
	current  []byte
	reader   io.ReadCloser
}

type parsedBody struct {
	jsonVersion uint64
	jsonReady   bool
	jsonValue   any
	formVersion uint64
	formReady   bool
	formValues  url.Values
}

func newRequestState(req *http.Request, host, port string) *requestState {
	state := &requestState{
		method:       req.Method,
		host:         host,
		hostPort:     port,
		path:         req.URL.Path,
		rawPath:      req.URL.RawPath,
		rawQuery:     req.URL.RawQuery,
		headers:      req.Header.Clone(),
		originalHost: host,
		body:         &bodyState{reader: req.Body},
	}
	if state.headers == nil {
		state.headers = make(http.Header)
	}
	if req.Body == nil || req.Body == http.NoBody {
		state.body.reader = nil
		state.body.loaded = true
	}
	return state
}

func (s *requestState) bodyContext(req *http.Request, headers http.Header) httpmedia.BodyContext {
	ctx := httpmedia.BodyContext{
		Media:      s.media(headers),
		Limit:      MaxBodyBytes,
		Loaded:     s.body.loaded,
		BodyBytes:  int64(len(s.body.current)),
		HasTrailer: len(req.Trailer) > 0,
		Encoded:    !encodingSupported(headers),
	}
	if !s.body.loaded {
		ctx.ContentLength = req.ContentLength
	}
	return ctx
}

func (s *requestState) media(headers http.Header) httpmedia.Media {
	values := headers.Values("Content-Type")
	if len(values) != 1 {
		return httpmedia.FromHeader(headers)
	}
	raw := values[0]
	if !s.mediaCached || s.mediaRaw != raw {
		s.mediaRaw = raw
		s.mediaValue = httpmedia.Parse(raw)
		s.mediaCached = true
	}
	return s.mediaValue
}

func cloneRequest(req *http.Request) *http.Request {
	out := new(http.Request)
	*out = *req
	out.URL = cloneURL(req.URL)
	out.Header = req.Header.Clone()
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	return out
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return &url.URL{}
	}
	out := new(url.URL)
	*out = *source
	if source.User != nil {
		user := *source.User
		out.User = &user
	}
	return out
}

func (s *requestState) modified(req *http.Request, bodyModified bool) bool {
	if s.method != req.Method || s.host != s.originalHost || s.path != req.URL.Path ||
		s.rawPath != req.URL.RawPath || s.rawQuery != req.URL.RawQuery || bodyModified {
		return true
	}
	return !headersEqual(s.headers, req.Header)
}

func (s *requestState) writeTo(out *http.Request) {
	out.Method = s.method
	if s.host != s.originalHost {
		out.Host = authority(s.host, s.hostPort)
	}
	if out.URL == nil {
		out.URL = &url.URL{}
	}
	out.URL.Path = s.path
	out.URL.RawPath = s.rawPath
	out.URL.RawQuery = s.rawQuery
	out.Header = s.headers.Clone()
	if s.body.loaded {
		data := s.body.current
		if len(data) == 0 {
			out.Body = http.NoBody
		} else {
			out.Body = io.NopCloser(bytes.NewReader(data))
		}
		if s.body.touched && !bytes.Equal(s.body.current, s.body.original) {
			out.ContentLength = int64(len(data))
			out.TransferEncoding = nil
			out.Header.Del("Content-Length")
			out.GetBody = nil
			if len(out.Trailer) > 0 {
				out.Trailer = nil
			}
		}
		out.GetBody = nil
		return
	}
	if s.body.touched && s.body.reader != nil {
		out.Body = s.body.reader
		out.GetBody = nil
	}
}

func authority(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func headersEqual(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for key, values := range a {
		other, ok := b[key]
		if !ok || len(values) != len(other) {
			return false
		}
		for i := range values {
			if values[i] != other[i] {
				return false
			}
		}
	}
	return true
}

func (s *requestState) match(req *http.Request, rule *compiledRule, deviceMAC string) (bool, string, error) {
	match := rule.rule.Match
	if match.DeviceMAC != "" && !strings.EqualFold(match.DeviceMAC, deviceMAC) {
		return false, "", nil
	}
	if rule.host != nil && !rule.host.Match(s.host) {
		return false, "", nil
	}
	if len(rule.methods) > 0 {
		if _, ok := rule.methods[strings.ToUpper(s.method)]; !ok {
			return false, "", nil
		}
	}
	if rule.path != nil && !rule.path.matches(s.path) {
		return false, "", nil
	}
	if len(rule.query) > 0 {
		values, err := url.ParseQuery(s.rawQuery)
		if err != nil {
			return false, "", nil
		}
		for _, item := range rule.query {
			list, present := values[item.name]
			if !item.match.matchesAny(list, present) {
				return false, "", nil
			}
		}
	}
	for _, item := range rule.headers {
		values, present := s.headers[item.name]
		if !item.match.matchesAny(values, present) {
			return false, "", nil
		}
	}
	if rule.body != nil {
		plan := httpmedia.PlanBody(s.bodyContext(req, s.headers), httpmedia.NeedMatch)
		if plan.Skipped() {
			return false, plan.Reason, nil
		}
		if plan.Read {
			ok, message, err := s.ensureBody(req)
			if err != nil {
				return false, "", err
			}
			if !ok {
				if message == "" {
					return false, "", nil
				}
				return false, message, nil
			}
		}
		if !rule.body.matchesBytes(s.body.current) {
			return false, "", nil
		}
	}
	return true, "", nil
}

func (s *requestState) ensureBody(req *http.Request) (bool, string, error) {
	if s.body.loaded {
		return true, "", nil
	}
	if s.body.tooLarge {
		return false, "请求正文超过修改上限", nil
	}
	if !encodingSupported(s.headers) {
		return false, "压缩正文不支持匹配或修改", nil
	}
	data, err := io.ReadAll(io.LimitReader(s.body.reader, MaxBodyBytes+1))
	if err != nil {
		return false, "", fmt.Errorf("读取请求正文失败: %w", err)
	}
	if len(data) > MaxBodyBytes {
		s.body.tooLarge = true
		s.body.touched = true
		s.body.reader = &replayReadCloser{
			Reader: io.MultiReader(bytes.NewReader(data), s.body.reader),
			Closer: s.body.reader,
		}
		return false, "请求正文超过修改上限", nil
	}
	s.body.loaded = true
	s.body.touched = true
	s.body.version++
	s.body.original = append([]byte(nil), data...)
	s.body.current = append([]byte(nil), data...)
	return true, "", nil
}

type replayReadCloser struct {
	io.Reader
	io.Closer
}

func encodingSupported(headers http.Header) bool {
	for _, value := range headers.Values("Content-Encoding") {
		for _, token := range strings.Split(value, ",") {
			encoding := strings.ToLower(strings.TrimSpace(token))
			if encoding != "" && encoding != "identity" {
				return false
			}
		}
	}
	return true
}

func (s *requestState) applyRule(req *http.Request, rule *compiledRule) (string, string, error) {
	action := rule.rule.Action
	before := s.snapshot()
	candidate := before.clone()
	bodyLoadedBefore := s.body.loaded
	var outcome bodyActionOutcome
	var message string

	if action.Method != "" {
		candidate.method = action.Method
	}
	if action.Host != "" {
		candidate.host = action.Host
	}
	if action.Path != "" {
		candidate.path = action.Path
		candidate.rawPath = ""
	}
	if len(action.Query) > 0 {
		updated, message, ok := applyQuery(candidate.rawQuery, action.Query)
		if !ok {
			return OutcomeSkipped, message, nil
		}
		candidate.rawQuery = updated
	}
	applyHeaderActions(candidate.headers, action.Headers)
	applyCookieActions(candidate.headers, action.Cookies)
	if action.Body != nil {
		plan := httpmedia.PlanBody(s.bodyContext(req, candidate.headers), bodyNeed(action.Body.Mode))
		if plan.Skipped() {
			return OutcomeSkipped, plan.Reason, nil
		}
		if plan.Read {
			ok, readMessage, err := s.ensureBody(req)
			if err != nil {
				return "", "", err
			}
			if !ok {
				if readMessage == "" {
					readMessage = "请求正文不可修改"
				}
				return OutcomeSkipped, readMessage, nil
			}
		}
		if !bodyLoadedBefore {
			before.body = append([]byte(nil), s.body.current...)
			candidate.body = append([]byte(nil), s.body.current...)
		}
		outcome, message = s.applyBodyAction(candidate.headers, action.Body, rule)
		if message != "" {
			return OutcomeSkipped, message, nil
		}
		candidate.body = outcome.data
	}
	changed := !before.equal(candidate)
	s.method = candidate.method
	s.host = candidate.host
	s.path = candidate.path
	s.rawPath = candidate.rawPath
	s.rawQuery = candidate.rawQuery
	s.headers = candidate.headers
	if action.Body != nil {
		previous := s.body.current
		s.body.current = candidate.body
		s.body.touched = true
		if !bytes.Equal(previous, s.body.current) {
			s.body.version++
		}
		s.cacheParsedBody(outcome)
	}
	if changed {
		return OutcomeApplied, "", nil
	}
	return OutcomeNoChange, "", nil
}

func bodyNeed(mode string) httpmedia.Need {
	switch mode {
	case BodyReplace:
		return httpmedia.NeedReplace
	case BodyJSONMerge:
		return httpmedia.NeedJSON
	case BodyForm:
		return httpmedia.NeedForm
	default:
		return 0
	}
}

func (s *requestState) cacheParsedBody(outcome bodyActionOutcome) {
	switch outcome.parsed {
	case httpmedia.KindJSON:
		s.parsed.jsonVersion = s.body.version
		s.parsed.jsonReady = true
		s.parsed.jsonValue = outcome.jsonValue
	case httpmedia.KindForm:
		s.parsed.formVersion = s.body.version
		s.parsed.formReady = true
		s.parsed.formValues = outcome.formValues
	}
}

type stateSnapshot struct {
	method   string
	host     string
	path     string
	rawPath  string
	rawQuery string
	headers  http.Header
	body     []byte
}

func (s *requestState) snapshot() stateSnapshot {
	return stateSnapshot{
		method: s.method, host: s.host, path: s.path, rawPath: s.rawPath, rawQuery: s.rawQuery,
		headers: s.headers.Clone(),
		body:    append([]byte(nil), s.body.current...),
	}
}

func (s stateSnapshot) clone() stateSnapshot {
	out := s
	out.headers = s.headers.Clone()
	out.body = append([]byte(nil), s.body...)
	return out
}

func (s stateSnapshot) equal(other stateSnapshot) bool {
	return s.method == other.method && s.host == other.host && s.path == other.path &&
		s.rawPath == other.rawPath && s.rawQuery == other.rawQuery &&
		bytes.Equal(s.body, other.body) && headersEqual(s.headers, other.headers)
}

func applyQuery(rawQuery string, actions []QueryAction) (string, string, bool) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return rawQuery, "查询字符串无法解析", false
	}
	before := cloneValues(values)
	for _, action := range actions {
		switch action.Op {
		case ActionSet:
			values.Set(action.Name, action.Value)
		case ActionAdd:
			values.Add(action.Name, action.Value)
		case ActionRemove:
			values.Del(action.Name)
		}
	}
	if valuesEqual(before, values) {
		return rawQuery, "", true
	}
	return values.Encode(), "", true
}

func cloneValues(values url.Values) url.Values {
	out := make(url.Values, len(values))
	for key, list := range values {
		out[key] = append([]string(nil), list...)
	}
	return out
}

func valuesEqual(a, b url.Values) bool {
	if len(a) != len(b) {
		return false
	}
	for key, list := range a {
		other, ok := b[key]
		if !ok || len(list) != len(other) {
			return false
		}
		for i := range list {
			if list[i] != other[i] {
				return false
			}
		}
	}
	return true
}

func applyHeaderActions(headers http.Header, actions []HeaderAction) {
	for _, action := range actions {
		switch action.Op {
		case ActionSet:
			headers.Set(action.Name, action.Value)
		case ActionAdd:
			headers.Add(action.Name, action.Value)
		case ActionRemove:
			headers.Del(action.Name)
		}
	}
}

type cookieEntry struct {
	name  string
	value string
	raw   string
}

func parseCookies(headers http.Header) []cookieEntry {
	var entries []cookieEntry
	for _, line := range headers.Values("Cookie") {
		for _, raw := range strings.Split(line, ";") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			name, value, found := strings.Cut(raw, "=")
			if !found {
				name, value = raw, ""
			}
			entries = append(entries, cookieEntry{name: strings.TrimSpace(name), value: strings.TrimSpace(value), raw: raw})
		}
	}
	return entries
}

func applyCookieActions(headers http.Header, actions []CookieAction) {
	entries := parseCookies(headers)
	changed := false
	for _, action := range actions {
		switch action.Op {
		case ActionSet:
			replaced := false
			kept := entries[:0]
			for _, entry := range entries {
				if entry.name != action.Name {
					kept = append(kept, entry)
					continue
				}
				if !replaced {
					kept = append(kept, cookieEntry{name: action.Name, value: action.Value, raw: cookieValue(action.Name, action.Value)})
					replaced = true
				}
			}
			entries = kept
			if !replaced {
				entries = append(entries, cookieEntry{name: action.Name, value: action.Value, raw: cookieValue(action.Name, action.Value)})
			}
			changed = true
		case ActionAdd:
			entries = append(entries, cookieEntry{name: action.Name, value: action.Value, raw: cookieValue(action.Name, action.Value)})
			changed = true
		case ActionRemove:
			kept := entries[:0]
			for _, entry := range entries {
				if entry.name != action.Name {
					kept = append(kept, entry)
				} else {
					changed = true
				}
			}
			entries = kept
		}
	}
	if !changed {
		return
	}
	if len(entries) == 0 {
		headers.Del("Cookie")
		return
	}
	parts := make([]string, len(entries))
	for i, entry := range entries {
		parts[i] = entry.raw
	}
	headers.Set("Cookie", strings.Join(parts, "; "))
}

func cookieValue(name, value string) string {
	return name + "=" + value
}

type bodyActionOutcome struct {
	data       []byte
	parsed     httpmedia.Kind
	jsonValue  any
	formValues url.Values
}

func (s *requestState) applyBodyAction(headers http.Header, action *BodyAction, rule *compiledRule) (bodyActionOutcome, string) {
	switch action.Mode {
	case BodyReplace:
		if action.ContentType != "" {
			headers.Set("Content-Type", action.ContentType)
		}
		return bodyActionOutcome{data: rule.bodyValue}, ""
	case BodyJSONMerge:
		base, ok := s.jsonBase()
		if !ok {
			return bodyActionOutcome{}, "请求正文不是合法 JSON 或合并失败"
		}
		merged := mergePatch(base, rule.bodyJSON)
		data, ok := encodeJSONValue(merged)
		if !ok {
			return bodyActionOutcome{}, "请求正文不是合法 JSON 或合并失败"
		}
		if action.ContentType != "" {
			headers.Set("Content-Type", action.ContentType)
		} else if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "application/json")
		}
		return bodyActionOutcome{data: data, parsed: httpmedia.KindJSON, jsonValue: merged}, ""
	case BodyForm:
		values, ok := s.formBase()
		if !ok {
			return bodyActionOutcome{}, "表单正文无法解析"
		}
		for _, item := range action.Form {
			switch item.Op {
			case ActionSet:
				values.Set(item.Name, item.Value)
			case ActionAdd:
				values.Add(item.Name, item.Value)
			case ActionRemove:
				values.Del(item.Name)
			}
		}
		if action.ContentType != "" {
			headers.Set("Content-Type", action.ContentType)
		} else if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return bodyActionOutcome{data: []byte(values.Encode()), parsed: httpmedia.KindForm, formValues: values}, ""
	default:
		return bodyActionOutcome{}, "正文修改模式非法"
	}
}

func (s *requestState) jsonBase() (any, bool) {
	if s.parsed.jsonReady && s.parsed.jsonVersion == s.body.version {
		return cloneJSONValue(s.parsed.jsonValue), true
	}
	if len(s.body.current) == 0 {
		return map[string]any{}, true
	}
	return decodeJSONValue(s.body.current)
}

func (s *requestState) formBase() (url.Values, bool) {
	if s.parsed.formReady && s.parsed.formVersion == s.body.version {
		return cloneValues(s.parsed.formValues), true
	}
	values, err := url.ParseQuery(string(s.body.current))
	if err != nil {
		return nil, false
	}
	if values == nil {
		values = make(url.Values)
	}
	return values, true
}

func cloneJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = cloneJSONValue(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = cloneJSONValue(item)
		}
		return out
	default:
		return value
	}
}

func decodeJSONValue(data []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return value, true
}

func encodeJSONValue(value any) ([]byte, bool) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true
}

func mergePatch(target, patch any) any {
	patchMap, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	targetMap, ok := target.(map[string]any)
	if !ok {
		targetMap = map[string]any{}
	}
	for key, value := range patchMap {
		if value == nil {
			delete(targetMap, key)
			continue
		}
		targetMap[key] = mergePatch(targetMap[key], value)
	}
	return targetMap
}
