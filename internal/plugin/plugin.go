// Package plugin 定义编译期 TLS 插件契约、能力接口与内置注册表。
package plugin

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Host 是插件可用的唯一网络出口，由宿主实现 AIA 的出口、地址与 TLS 约束。
type Host interface {
	FetchAIA(ctx context.Context, rawURL string) ([]byte, error)
}

// EventKind 标识可观测事件。
type EventKind string

const (
	EventChainRequested      EventKind = "chain_requested"
	EventChainSupplied       EventKind = "chain_supplied"
	EventChainFailed         EventKind = "chain_failed"
	EventConstraintRejected  EventKind = "constraint_rejected"
	EventUnsafeCompatAllowed EventKind = "unsafe_compat_allowed"
	EventVerifySucceeded     EventKind = "verify_succeeded"
	EventVerifyFailed        EventKind = "verify_failed"
)

// Event 是计数与状态展示使用的观测事件。
type Event struct {
	Kind     EventKind
	Host     string
	PluginID string
	Err      error
}

// Observer 接收校验流程与插件上报的事件；实现必须并发安全。
type Observer interface {
	Observe(Event)
}

// ObserverFunc 适配函数式观测器。
type ObserverFunc func(Event)

func (f ObserverFunc) Observe(event Event) {
	if f != nil {
		f(event)
	}
}

// ChainRequest 是缺链时传给链补充能力的信息。
type ChainRequest struct {
	Hostname string
	Certs    []*x509.Certificate
	Err      error
	Host     Host
	Observer Observer
}

// ChainProvider 在标准校验因缺链失败时补充中间证书，仍需宿主重新完整校验。
type ChainProvider interface {
	ProvideChain(ctx context.Context, req ChainRequest) ([]*x509.Certificate, error)
}

// ConstraintRequest 是标准校验通过后的证书与主机信息。
type ConstraintRequest struct {
	Hostname       string
	Certs          []*x509.Certificate
	VerifiedChains [][]*x509.Certificate
	Observer       Observer
}

// Constraint 在标准校验通过后附加约束；返回非 nil 即拒绝。
type Constraint interface {
	Check(ctx context.Context, req ConstraintRequest) error
}

// Config 是插件构造输入。
type Config struct {
	Params   json.RawMessage
	DataPath string
}

// Factory 构造插件实例；实例可同时实现多个能力接口。
type Factory func(Config) (any, error)

// Definition 描述一个编译进二进制的插件。
type Definition struct {
	ID          string
	Name        string
	Version     string
	Description string
	Source      string
	DataFile    string
	New         Factory
}

// Active 是已构造的插件实例及其定义。
type Active struct {
	Definition Definition
	Instance   any
}

var (
	pluginIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	registryMu      sync.Mutex
	registry        = make(map[string]Definition)
)

// Validate 检查元数据与数据文件相对路径。
func (d Definition) Validate() error {
	switch {
	case !pluginIDPattern.MatchString(d.ID):
		return fmt.Errorf("插件 ID 非法: %q", d.ID)
	case strings.TrimSpace(d.Name) == "":
		return fmt.Errorf("插件 %s 缺少名称", d.ID)
	case strings.TrimSpace(d.Version) == "":
		return fmt.Errorf("插件 %s 缺少版本", d.ID)
	case strings.TrimSpace(d.Description) == "":
		return fmt.Errorf("插件 %s 缺少描述", d.ID)
	case strings.TrimSpace(d.Source) == "":
		return fmt.Errorf("插件 %s 缺少来源", d.ID)
	case d.New == nil:
		return fmt.Errorf("插件 %s 缺少构造工厂", d.ID)
	}
	if d.DataFile == "" {
		return nil
	}
	if strings.Contains(d.DataFile, `\`) {
		return fmt.Errorf("插件 %s 数据路径必须使用斜杠", d.ID)
	}
	cleaned := path.Clean(d.DataFile)
	if cleaned != d.DataFile || path.IsAbs(cleaned) || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("插件 %s 数据路径必须是受控相对路径: %q", d.ID, d.DataFile)
	}
	return nil
}

// Build 解析数据路径并构造插件实例。
func (d Definition) Build(params json.RawMessage, dataDir string) (Active, error) {
	if err := d.Validate(); err != nil {
		return Active{}, err
	}
	if len(params) > 0 && !json.Valid(params) {
		return Active{}, fmt.Errorf("插件 %s 参数不是合法 JSON", d.ID)
	}
	cfg := Config{Params: params}
	if d.DataFile != "" {
		if strings.TrimSpace(dataDir) == "" {
			return Active{}, fmt.Errorf("插件 %s 缺少数据目录", d.ID)
		}
		cfg.DataPath = filepath.Join(dataDir, filepath.FromSlash(d.DataFile))
	}
	instance, err := d.New(cfg)
	if err != nil {
		return Active{}, fmt.Errorf("构造插件 %s: %w", d.ID, err)
	}
	if instance == nil {
		return Active{}, fmt.Errorf("插件 %s 构造结果为空", d.ID)
	}
	return Active{Definition: d, Instance: instance}, nil
}

// Register 注册内置插件；重复或非法定义视为编程错误。
func Register(def Definition) {
	if err := def.Validate(); err != nil {
		panic("plugin: " + err.Error())
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[def.ID]; exists {
		panic("plugin: 重复注册 " + def.ID)
	}
	registry[def.ID] = def
}

// Builtins 返回按 ID 排序的已编译内置插件只读快照。
func Builtins() []Definition {
	registryMu.Lock()
	defer registryMu.Unlock()
	out := make([]Definition, 0, len(registry))
	for _, def := range registry {
		out = append(out, def)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
