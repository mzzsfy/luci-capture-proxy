package manager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

const (
	defaultFlowListLimit = 100
	maxFlowListLimit     = defaultFlowListLimit
)

// TestUpstreamRequest 是上游连通性测试输入。
type TestUpstreamRequest struct {
	UpstreamID string `json:"upstream_id"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
}

// TestUpstreamResult 是上游连通性测试结果。
type TestUpstreamResult struct {
	UpstreamID   string `json:"upstream_id"`
	UpstreamName string `json:"upstream_name"`
	Scheme       string `json:"scheme"`
	TargetHost   string `json:"target_host"`
	TargetPort   int    `json:"target_port"`
	LatencyMs    int64  `json:"latency_ms"`
}

// TestUpstream 尝试经指定上游建立到目标的隧道，不发送应用数据。
func (m *Manager) TestUpstream(ctx context.Context, request TestUpstreamRequest) (TestUpstreamResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	state := m.state.Load()
	if state == nil {
		return TestUpstreamResult{}, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	proxyConfig, ok := state.compiled.UpstreamByID(request.UpstreamID)
	if !ok {
		return TestUpstreamResult{}, newApplyError(CodeNotFound, "上游不存在: "+request.UpstreamID, nil)
	}
	targetHost, err := domain.NormalizeHost(request.TargetHost)
	if err != nil {
		return TestUpstreamResult{}, newApplyError(CodeBadRequest, "目标主机非法: "+err.Error(), nil)
	}
	if request.TargetPort <= 0 || request.TargetPort > 65535 {
		return TestUpstreamResult{}, newApplyError(CodeBadRequest, fmt.Sprintf("目标端口非法: %d", request.TargetPort), nil)
	}
	started := m.now()
	conn, err := upstream.DialTunnel(
		ctx,
		proxyConfig,
		upstream.Target{Host: targetHost, Port: request.TargetPort},
		time.Duration(state.compiled.Limits().DialTimeout),
	)
	if err != nil {
		return TestUpstreamResult{}, newApplyError(CodeUpstreamTestFailed, "上游连接失败: "+err.Error(), nil)
	}
	_ = conn.Close()
	return TestUpstreamResult{
		UpstreamID:   proxyConfig.ID,
		UpstreamName: proxyConfig.Name,
		Scheme:       proxyConfig.Scheme,
		TargetHost:   targetHost,
		TargetPort:   request.TargetPort,
		LatencyMs:    m.now().Sub(started).Milliseconds(),
	}, nil
}

// ListFlows 按查询条件返回最近完成的 flow 轻量视图。
func (m *Manager) ListFlows(query flow.Query) ([]flow.Summary, error) {
	if query.Limit <= 0 {
		query.Limit = defaultFlowListLimit
	}
	if query.Limit > maxFlowListLimit {
		return nil, newApplyError(CodeBadRequest, fmt.Sprintf("limit 不能超过 %d", maxFlowListLimit), nil)
	}
	if query.Offset < 0 {
		return nil, newApplyError(CodeBadRequest, "offset 不能为负", nil)
	}
	store, err := m.prepareFlowQuery(&query)
	if err != nil {
		return nil, err
	}
	flows, err := store.ListSummaries(query)
	if err != nil {
		return nil, fmt.Errorf("读取 flow: %w", err)
	}
	return flows, nil
}

// FlowStats 汇总全部匹配的 flow，不接受分页。
func (m *Manager) FlowStats(ctx context.Context, query flow.Query) (flow.Stats, error) {
	if query.Offset != 0 || query.Limit != 0 {
		return flow.Stats{}, newApplyError(CodeBadRequest, "统计不支持 offset 或 limit 分页", nil)
	}
	store, err := m.prepareFlowQuery(&query)
	if err != nil {
		return flow.Stats{}, err
	}
	stats, err := store.Stats(ctx, query)
	if err != nil {
		return flow.Stats{}, fmt.Errorf("统计 flow: %w", err)
	}
	return stats, nil
}

func (m *Manager) prepareFlowQuery(query *flow.Query) (*flow.Store, error) {
	if !query.Since.IsZero() && !query.Until.IsZero() && query.Since.After(query.Until) {
		return nil, newApplyError(CodeBadRequest, "since 不能晚于 until", nil)
	}
	if query.DeviceMAC != "" {
		mac, err := config.NormalizeMAC(query.DeviceMAC)
		if err != nil {
			return nil, newApplyError(CodeBadRequest, "设备 MAC 非法", nil)
		}
		query.DeviceMAC = mac
	}
	if query.Host != "" {
		host, err := domain.NormalizeHost(query.Host)
		if err != nil {
			return nil, newApplyError(CodeBadRequest, "主机过滤条件非法: "+err.Error(), nil)
		}
		query.Host = host
	}
	if err := query.ValidateFilters(); err != nil {
		return nil, newApplyError(CodeBadRequest, err.Error(), nil)
	}
	store := m.flowStore()
	if store == nil {
		return nil, newApplyError(CodeNotReady, "flow 存储未就绪", nil)
	}
	return store, nil
}

// GetFlow 按 Flow ID 返回包含头部与正文样本的完整 flow。
func (m *Manager) GetFlow(id string) (flow.Flow, error) {
	if strings.TrimSpace(id) == "" {
		return flow.Flow{}, newApplyError(CodeBadRequest, "flow id 不能为空", nil)
	}
	store := m.flowStore()
	if store == nil {
		return flow.Flow{}, newApplyError(CodeNotReady, "flow 存储未就绪", nil)
	}
	found, ok, err := store.Get(id)
	if err != nil {
		return flow.Flow{}, fmt.Errorf("读取 flow: %w", err)
	}
	if !ok {
		return flow.Flow{}, newApplyError(CodeNotFound, "flow 不存在: "+id, nil)
	}
	return found, nil
}

// ClearFlows 删除全部 flow。
func (m *Manager) ClearFlows() error {
	store := m.flowStore()
	if store == nil {
		return newApplyError(CodeNotReady, "flow 存储未就绪", nil)
	}
	if err := store.Clear(); err != nil {
		return fmt.Errorf("清空 flow: %w", err)
	}
	return nil
}

func (m *Manager) flowStore() *flow.Store {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flows
}

// CACertificate 返回根 CA 的 PEM 与指纹。
func (m *Manager) CACertificate() ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ca == nil {
		return nil, "", errors.New("CA 未加载")
	}
	pem := append([]byte(nil), m.ca.CertificatePEM()...)
	return pem, m.ca.FingerprintSHA256(), nil
}
