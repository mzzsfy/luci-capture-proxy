package proxy

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestUpstreamTransport_H2Negotiation(t *testing.T) {
	cases := []struct {
		name               string
		originH2           bool
		wantOriginProtocol string
		wantNegotiatedALPN string
	}{
		{
			name:               "h2源站",
			originH2:           true,
			wantOriginProtocol: "HTTP/2.0",
			wantNegotiatedALPN: "h2",
		},
		{
			name:               "仅HTTP1源站",
			originH2:           false,
			wantOriginProtocol: "HTTP/1.1",
			wantNegotiatedALPN: "http/1.1",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			pki := newTestPKI(t)
			handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
				_, _ = io.WriteString(w, "upstream-ok")
			})
			origin := startTLSOrigin(t, pki.leaf, item.originH2, handler)
			compiled := compileTestConfig(t, nil)
			upgrader := newTestUpgrader(pki.roots)
			session := &connSession{
				ctx:        context.Background(),
				admission:  Admission{Config: compiled, Upgrader: upgrader},
				dest:       origin,
				scheme:     "https",
				transports: make(map[transportKey]*transportEntry),
			}
			t.Cleanup(func() {
				session.closeIdleConnections()
			})
			entry := session.transportFor(config.RouteDecision{}, testPolicyHost, int(origin.Port()), false)
			request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/upstream", "", nil)
			response, err := entry.transport.RoundTrip(request)
			if err != nil {
				t.Fatalf("上游请求失败: %v", err)
			}
			body := readAllString(t, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK || body != "upstream-ok" {
				t.Fatalf("上游响应异常: status=%d body=%q", response.StatusCode, body)
			}
			observed := nextRequest(t, received)
			if observed.proto != item.wantOriginProtocol {
				t.Fatalf("源站协议异常: got %q want %q", observed.proto, item.wantOriginProtocol)
			}
			calls := upgrader.callList()
			if len(calls) != 1 {
				t.Fatalf("上游 TLS 握手次数异常: %+v", calls)
			}
			if calls[0].negotiated != item.wantNegotiatedALPN {
				t.Fatalf("上游 ALPN 协商异常: got %q want %q", calls[0].negotiated, item.wantNegotiatedALPN)
			}
			if !containsString(calls[0].nextProtos, "h2") || !containsString(calls[0].nextProtos, "http/1.1") {
				t.Fatalf("上游 ALPN 提议异常: %v", calls[0].nextProtos)
			}
		})
	}
}
