package proxy

import (
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestUpstreamTransport_LimitsResponseHeadersByConfiguredHeaderLimit(t *testing.T) {
	const testHeaderLimit = 24 << 10
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.SNIReadLimit = testHeaderLimit
	})
	session := &connSession{admission: Admission{Config: compiled}}

	transport := session.newHTTPTransport(&transportEntry{})

	if transport.MaxResponseHeaderBytes != testHeaderLimit {
		t.Fatalf("响应头上限 = %d, want %d", transport.MaxResponseHeaderBytes, testHeaderLimit)
	}
}
