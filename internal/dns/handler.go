package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
)

const (
	soaSerial             = 1
	soaRefresh            = time.Hour
	soaRetry              = 5 * time.Minute
	soaExpire             = 24 * time.Hour
	maxStaleConfigRetries = 2
)

// HandlerConfig 是新建设备 DNS Handler 所需的依赖。
type HandlerConfig struct {
	MAC       string
	Catalog   *Catalog
	Config    func() *config.Compiled
	Forwarder *Forwarder
	Now       func() time.Time
}

// Handler 按设备策略应答 fake 记录，其余查询转发原上游。
type Handler struct {
	mac       string
	catalog   *Catalog
	snapshot  func() *config.Compiled
	forwarder *Forwarder
	now       func() time.Time
	limiter   rateLimiter
	settings  settingsCache
}

// NewHandler 创建每设备 DNS Handler。
func NewHandler(cfg HandlerConfig) *Handler {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	forwarder := cfg.Forwarder
	if forwarder == nil {
		forwarder = &Forwarder{}
	}
	return &Handler{
		mac:       cfg.MAC,
		catalog:   cfg.Catalog,
		snapshot:  cfg.Config,
		forwarder: forwarder,
		now:       now,
	}
}

// Handle 处理一条原始 DNS 报文；upstream 为客户端原始访问的 DNS 服务器地址。
func (h *Handler) Handle(ctx context.Context, network string, query []byte, upstream string) ([]byte, error) {
	compiled := h.snapshotConfig()
	effective := h.settings.get(compiled)
	request := new(dns.Msg)
	unpackErr := request.Unpack(query)
	if !h.limiter.allow(effective.maxQueriesPerSecond, h.now()) {
		if unpackErr != nil {
			return rawErrorResponse(query, unpackErr, dns.RcodeRefused)
		}
		return h.writeReply(request, dns.RcodeRefused)
	}
	if unpackErr != nil {
		return rawErrorResponse(query, unpackErr, dns.RcodeFormatError)
	}
	if len(request.Question) != 1 || request.Response || request.Opcode != dns.OpcodeQuery {
		return h.forward(ctx, network, upstream, query, request)
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET {
		return h.forward(ctx, network, upstream, query, request)
	}
	host, err := domain.NormalizeHost(question.Name)
	if err != nil {
		return h.forward(ctx, network, upstream, query, request)
	}
	refresh := func() {
		compiled = h.snapshotConfig()
		effective = h.settings.get(compiled)
	}
	for attempt := 0; ; attempt++ {
		if compiled == nil || !effective.valid || !compiled.MatchPolicy(h.mac, host) {
			return h.forward(ctx, network, upstream, query, request)
		}
		switch question.Qtype {
		case dns.TypeA:
			if h.catalog == nil {
				return h.forward(ctx, network, upstream, query, request)
			}
			mapping, err := h.catalog.Allocate(compiled, h.mac, host, upstream)
			if err != nil {
				if errors.Is(err, ErrStaleConfig) && attempt < maxStaleConfigRetries {
					refresh()
					continue
				}
				return h.forward(ctx, network, upstream, query, request)
			}
			reply := h.newReply(request)
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    durationToTTL(effective.fakeTTL),
				},
				A: net.IP(mapping.FakeIP.AsSlice()),
			}}
			return reply.Pack()
		case dns.TypeAAAA, dns.TypeSVCB, dns.TypeHTTPS:
			if h.catalog != nil {
				err := h.catalog.CheckRevision(effective.revision)
				if err != nil {
					if errors.Is(err, ErrStaleConfig) && attempt < maxStaleConfigRetries {
						refresh()
						continue
					}
					return h.forward(ctx, network, upstream, query, request)
				}
			}
			reply := h.newReply(request)
			ttl := durationToTTL(effective.negativeTTL)
			reply.Ns = []dns.RR{&dns.SOA{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeSOA,
					Class:  dns.ClassINET,
					Ttl:    ttl,
				},
				Ns:      question.Name,
				Mbox:    question.Name,
				Serial:  soaSerial,
				Refresh: durationToTTL(soaRefresh),
				Retry:   durationToTTL(soaRetry),
				Expire:  durationToTTL(soaExpire),
				Minttl:  ttl,
			}}
			return reply.Pack()
		default:
			return h.forward(ctx, network, upstream, query, request)
		}
	}
}

func (h *Handler) snapshotConfig() *config.Compiled {
	if h.snapshot == nil {
		return nil
	}
	return h.snapshot()
}

func (h *Handler) newReply(request *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.RecursionAvailable = true
	return reply
}

func (h *Handler) writeReply(request *dns.Msg, rcode int) ([]byte, error) {
	reply := h.newReply(request)
	reply.Rcode = rcode
	return reply.Pack()
}

func (h *Handler) forward(ctx context.Context, network, upstream string, query []byte, request *dns.Msg) ([]byte, error) {
	response, err := h.forwarder.Exchange(ctx, network, upstream, query)
	if err != nil {
		return h.writeReply(request, dns.RcodeServerFailure)
	}
	return response, nil
}

func rawErrorResponse(query []byte, unpackErr error, rcode int) ([]byte, error) {
	if len(query) < 2 {
		return nil, unpackErr
	}
	reply := &dns.Msg{MsgHdr: dns.MsgHdr{
		Id:       binary.BigEndian.Uint16(query[:2]),
		Response: true,
		Rcode:    rcode,
	}}
	raw, err := reply.Pack()
	if err != nil {
		return nil, fmt.Errorf("构造错误响应: %w", err)
	}
	return raw, nil
}

func durationToTTL(duration time.Duration) uint32 {
	if duration <= 0 {
		return 0
	}
	seconds := duration / time.Second
	if seconds > time.Duration(math.MaxUint32)*time.Second {
		return math.MaxUint32
	}
	return uint32(seconds)
}

type rateLimiter struct {
	mu          sync.Mutex
	initialized bool
	tokens      float64
	last        time.Time
}

func (l *rateLimiter) allow(rate int, now time.Time) bool {
	if rate <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.initialized {
		l.initialized = true
		l.tokens = float64(rate)
		l.last = now
	} else {
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens += elapsed * float64(rate)
			l.last = now
		} else if elapsed < 0 {
			l.last = now
		}
	}
	if l.tokens > float64(rate) {
		l.tokens = float64(rate)
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
