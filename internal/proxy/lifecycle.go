package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const phaseIDPrefix = "p"

var errConnectionClosedDuringPhase = errors.New("连接关闭时阶段未完成")

type lifecycleRecorder = interface {
	RecordConnection(flow.Connection) bool
	RecordPhase(flow.Phase) bool
}

type phaseDetails struct {
	host     string
	method   string
	path     string
	upstream string
	routeID  string
}

type phaseResult struct {
	statusCode    int
	requestBytes  int64
	responseBytes int64
	upstream      string
	routeID       string
}

type connectionLifecycle struct {
	recorder  lifecycleRecorder
	id        string
	deviceMAC string
	now       func() time.Time

	mu           sync.Mutex
	active       bool
	finished     bool
	sequence     uint64
	requestCount uint64
	flowCount    int
	phaseIDs     []string
	phases       map[string]*flow.Phase
	recorded     map[string]bool
	connection   flow.Connection
}

func newConnectionLifecycle(recorder lifecycleRecorder, id, deviceMAC string, startedAt time.Time, now func() time.Time) *connectionLifecycle {
	if recorder == nil {
		return nil
	}
	return &connectionLifecycle{
		recorder:  recorder,
		id:        id,
		deviceMAC: deviceMAC,
		now:       now,
		phases:    make(map[string]*flow.Phase),
		recorded:  make(map[string]bool),
		connection: flow.Connection{
			ID:        id,
			DeviceMAC: deviceMAC,
			StartedAt: startedAt,
		},
	}
}

func (l *connectionLifecycle) nextRequestID() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requestCount++
	return fmt.Sprintf("%s-r%d", l.id, l.requestCount)
}

func (l *connectionLifecycle) noteRequestFlow() {
	l.mu.Lock()
	l.flowCount++
	l.mu.Unlock()
}

func (l *connectionLifecycle) activate(host string, source flow.HostSource, protocol flow.Protocol) {
	l.mu.Lock()
	if l.finished {
		l.mu.Unlock()
		return
	}
	changed := !l.active
	l.active = true
	if host != "" && l.connection.Host != host {
		l.connection.Host = host
		changed = true
	}
	if source != "" && l.connection.HostSource != source {
		l.connection.HostSource = source
		changed = true
	}
	if protocol != "" && l.connection.Protocol != protocol {
		l.connection.Protocol = protocol
		changed = true
	}
	if !changed {
		l.mu.Unlock()
		return
	}
	connection := l.connection
	phases := l.takeCompletedLocked()
	l.mu.Unlock()
	l.recorder.RecordConnection(connection)
	l.recordPhases(phases)
}

func (l *connectionLifecycle) startPhase(scope flow.PhaseScope, kind flow.PhaseKind, requestID string, started time.Time, details phaseDetails) *phaseSpan {
	return l.startPhaseAt(scope, kind, requestID, started, details)
}

func (l *connectionLifecycle) startPhaseAt(scope flow.PhaseScope, kind flow.PhaseKind, requestID string, started time.Time, details phaseDetails) *phaseSpan {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finished {
		return nil
	}
	if started.IsZero() {
		started = l.now()
	}
	l.sequence++
	phase := &flow.Phase{
		ID:           fmt.Sprintf("%s-%s%d", l.id, phaseIDPrefix, l.sequence),
		ConnectionID: l.id,
		RequestID:    requestID,
		Scope:        scope,
		Kind:         kind,
		Sequence:     l.sequence,
		StartedAt:    started,
		Host:         details.host,
		Method:       details.method,
		Path:         details.path,
		Upstream:     details.upstream,
		RouteID:      details.routeID,
	}
	l.phases[phase.ID] = phase
	l.phaseIDs = append(l.phaseIDs, phase.ID)
	return &phaseSpan{lifecycle: l, id: phase.ID}
}

func (l *connectionLifecycle) completePhase(id string, status flow.PhaseStatus, err error, result phaseResult) {
	l.mu.Lock()
	phase, ok := l.phases[id]
	if !ok || phase.Status != "" {
		l.mu.Unlock()
		return
	}
	now := l.now()
	phase.CompletedAt = now
	phase.DurationMS = now.Sub(phase.StartedAt).Milliseconds()
	if phase.DurationMS < 0 {
		phase.DurationMS = 0
	}
	phase.Status = status
	if err != nil {
		phase.Error = err.Error()
	}
	phase.StatusCode = result.statusCode
	phase.RequestBytes = result.requestBytes
	phase.ResponseBytes = result.responseBytes
	if result.upstream != "" {
		phase.Upstream = result.upstream
	}
	if result.routeID != "" {
		phase.RouteID = result.routeID
	}
	var toRecord *flow.Phase
	if l.active && !l.recorded[id] {
		l.recorded[id] = true
		copy := *phase
		toRecord = &copy
	}
	l.mu.Unlock()
	if toRecord != nil {
		l.recorder.RecordPhase(*toRecord)
	}
}

func (l *connectionLifecycle) takeCompletedLocked() []flow.Phase {
	phases := make([]flow.Phase, 0, len(l.phaseIDs))
	for _, id := range l.phaseIDs {
		phase := l.phases[id]
		if phase == nil || phase.Status == "" || l.recorded[id] {
			continue
		}
		l.recorded[id] = true
		phases = append(phases, *phase)
	}
	return phases
}

func (l *connectionLifecycle) recordPhases(phases []flow.Phase) {
	for _, phase := range phases {
		l.recorder.RecordPhase(phase)
	}
}

func (l *connectionLifecycle) finish(ctx context.Context, flowRecorder FlowRecorder) (*flow.Flow, []flow.Phase) {
	l.mu.Lock()
	if l.finished {
		l.mu.Unlock()
		return nil, nil
	}
	if !l.active {
		l.finished = true
		l.mu.Unlock()
		return nil, nil
	}
	now := l.now()
	for _, id := range l.phaseIDs {
		phase := l.phases[id]
		if phase != nil && phase.Status == "" {
			phase.CompletedAt = now
			phase.DurationMS = now.Sub(phase.StartedAt).Milliseconds()
			if phase.DurationMS < 0 {
				phase.DurationMS = 0
			}
			phase.Status = flow.PhaseCancelled
			phase.Error = errConnectionClosedDuringPhase.Error()
		}
	}
	closeStatus := flow.PhaseClosed
	if ctx != nil && ctx.Err() != nil {
		closeStatus = flow.PhaseCancelled
	}
	l.sequence++
	closePhase := &flow.Phase{
		ID:           fmt.Sprintf("%s-%s%d", l.id, phaseIDPrefix, l.sequence),
		ConnectionID: l.id,
		Scope:        flow.PhaseScopeConnection,
		Kind:         flow.PhaseClose,
		Status:       closeStatus,
		Sequence:     l.sequence,
		StartedAt:    now,
		CompletedAt:  now,
	}
	if ctx != nil && ctx.Err() != nil {
		closePhase.Error = ctx.Err().Error()
	}
	l.phases[closePhase.ID] = closePhase
	l.phaseIDs = append(l.phaseIDs, closePhase.ID)

	connection := l.connection
	connection.CompletedAt = now
	connection.DurationMS = now.Sub(connection.StartedAt).Milliseconds()
	if connection.DurationMS < 0 {
		connection.DurationMS = 0
	}
	connection.Status, connection.Error = connectionResultLocked(l.phases, l.phaseIDs, ctx)
	connection.Phases = allPhasesLocked(l.phases, l.phaseIDs)
	phases := l.takeCompletedLocked()
	l.connection = connection
	needsConnectionFlow := l.flowCount == 0 &&
		(connection.Status == flow.PhaseFailed || connection.Status == flow.PhaseCancelled)
	l.finished = true
	l.mu.Unlock()

	l.recorder.RecordConnection(connection)
	l.recordPhases(phases)
	if !needsConnectionFlow || flowRecorder == nil {
		return nil, phases
	}
	record := flow.Flow{
		ID:           l.id,
		DeviceMAC:    connection.DeviceMAC,
		Protocol:     connection.Protocol,
		HostSource:   connection.HostSource,
		Host:         connection.Host,
		StartedAt:    connection.StartedAt,
		CompletedAt:  connection.CompletedAt,
		DurationMS:   connection.DurationMS,
		Error:        connection.Error,
		ConnectionID: l.id,
		Scope:        flow.ScopeConnection,
		Connection:   &connection,
	}
	return &record, phases
}

func connectionResultLocked(phases map[string]*flow.Phase, ids []string, ctx context.Context) (flow.PhaseStatus, string) {
	if ctx != nil && ctx.Err() != nil {
		return flow.PhaseCancelled, ctx.Err().Error()
	}
	result := flow.PhaseClosed
	message := ""
	for _, id := range ids {
		phase := phases[id]
		if phase == nil || phase.Scope != flow.PhaseScopeConnection {
			continue
		}
		if phase.Status == flow.PhaseFailed && message == "" {
			result = flow.PhaseFailed
			message = phase.Error
		}
		if phase.Status == flow.PhaseCancelled && result != flow.PhaseFailed && message == "" {
			result = flow.PhaseCancelled
			message = phase.Error
		}
	}
	return result, message
}

func allPhasesLocked(phases map[string]*flow.Phase, ids []string) []flow.Phase {
	out := make([]flow.Phase, 0, len(ids))
	for _, id := range ids {
		if phase := phases[id]; phase != nil {
			out = append(out, *phase)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Sequence < out[j].Sequence
	})
	return out
}

type phaseSpan struct {
	lifecycle *connectionLifecycle
	id        string
}

func (p *phaseSpan) complete(status flow.PhaseStatus, err error, result phaseResult) {
	if p == nil || p.lifecycle == nil {
		return
	}
	p.lifecycle.completePhase(p.id, status, err, result)
}

func (p *phaseSpan) finishError(err error) {
	if p == nil {
		return
	}
	p.complete(phaseStatusForError(err), err, phaseResult{})
}

func (p *phaseSpan) finishResult(err error, result phaseResult) {
	if p == nil {
		return
	}
	p.complete(phaseStatusForError(err), err, result)
}

func phaseStatusForError(err error) flow.PhaseStatus {
	if err == nil {
		return flow.PhaseSuccess
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return flow.PhaseCancelled
	}
	return flow.PhaseFailed
}

func tunnelCompletion(ctx context.Context) (flow.PhaseStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return flow.PhaseCancelled, ctx.Err()
	}
	return flow.PhaseClosed, nil
}

type requestTraceKey struct{}

type requestTrace struct {
	lifecycle *connectionLifecycle
	requestID string
	request   *phaseSpan

	mu                 sync.Mutex
	setupFailed        bool
	requestWriteFailed bool
}

func withRequestTrace(ctx context.Context, trace *requestTrace) context.Context {
	if trace == nil {
		return ctx
	}
	return context.WithValue(ctx, requestTraceKey{}, trace)
}

func requestTraceFromContext(ctx context.Context) *requestTrace {
	if ctx == nil {
		return nil
	}
	trace, _ := ctx.Value(requestTraceKey{}).(*requestTrace)
	return trace
}

func (t *requestTrace) requestWritten(err error) {
	if t == nil || t.request == nil {
		return
	}
	t.mu.Lock()
	t.requestWriteFailed = err != nil
	t.mu.Unlock()
	if err == nil {
		t.request.finishError(nil)
	}
}

func (t *requestTrace) connectionEstablished() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.setupFailed = false
	t.requestWriteFailed = false
	t.mu.Unlock()
}

func (t *requestTrace) markSetupFailed() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.setupFailed = true
	t.mu.Unlock()
}

func (t *requestTrace) setupDidFail() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.setupFailed
}

func (t *requestTrace) requestWriteDidFail() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.requestWriteFailed
}

func (t *requestTrace) startConnect(host string, decisionRouteID, upstream string) *phaseSpan {
	if t == nil || t.lifecycle == nil {
		return nil
	}
	return t.lifecycle.startPhase(flow.PhaseScopeConnection, flow.PhaseConnect, t.requestID, time.Time{}, phaseDetails{
		host: host, upstream: upstream, routeID: decisionRouteID,
	})
}

func (t *requestTrace) startUpstreamTLS(host, upstream string) *phaseSpan {
	if t == nil || t.lifecycle == nil {
		return nil
	}
	return t.lifecycle.startPhase(flow.PhaseScopeConnection, flow.PhaseUpstreamTLS, t.requestID, time.Time{}, phaseDetails{
		host: host, upstream: upstream,
	})
}

func (s *connSession) startLifecyclePhase(scope flow.PhaseScope, kind flow.PhaseKind, requestID string, started time.Time, details phaseDetails) *phaseSpan {
	if s.lifecycle == nil {
		return nil
	}
	return s.lifecycle.startPhaseAt(scope, kind, requestID, started, details)
}

func (s *connSession) activateLifecycle(host string, source flow.HostSource, protocol flow.Protocol) {
	if s.lifecycle != nil {
		s.lifecycle.activate(host, source, protocol)
	}
}

func (s *connSession) finishLifecycle() {
	if s.lifecycle == nil {
		return
	}
	record, _ := s.lifecycle.finish(s.ctx, s.server.opts.Flows)
	if record != nil && s.server.opts.Flows != nil {
		s.server.opts.Flows.Record(*record)
	}
}
