package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

type rpcCapture struct {
	method string
	params json.RawMessage
}

func startTestRPCServer(t *testing.T) (string, <-chan rpcCapture) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	socketPath := dir + "/rpc.sock"
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan rpcCapture, 4)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests <- rpcCapture{method: body.Method, params: body.Params}
		w.Header().Set("Content-Type", "application/json")
		if body.Method == "fail" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":{"code":"conflict","message":"测试错误"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"result":{"ok":true}}`)
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	return socketPath, requests
}

func TestRunRPC_SendsMethodAndStdinParams(t *testing.T) {
	socket, requests := startTestRPCServer(t)
	var output bytes.Buffer
	err := runRPC([]string{"--socket", socket, "--stdin", "diagnose"}, strings.NewReader(`{"device_mac":"02:00:00:00:00:01"}`), &output)
	if err != nil {
		t.Fatalf("runRPC: %v", err)
	}
	request := <-requests
	if request.method != "diagnose" || !strings.Contains(string(request.params), "02:00:00:00:00:01") {
		t.Fatalf("请求 = %+v", request)
	}
	if strings.TrimSpace(output.String()) != `{"result":{"ok":true}}` {
		t.Fatalf("输出 = %q", output.String())
	}
}

func TestRunRPC_RpcdDropsOnlyTransportSession(t *testing.T) {
	socket, requests := startTestRPCServer(t)
	for _, tc := range []struct{ option, method, input, want string }{
		{"--rpcd", "get_basic", `{"ubus_rpc_session":"test"}`, `{}`},
		{"--rpcd", "apply_basic", `{"ubus_rpc_session":"test","capture_enabled":false,"expected_revision":9007199254740993,"web":{"listen":":9876","username":"test","password":""}}`, `{"capture_enabled":false,"expected_revision":9007199254740993,"web":{"listen":":9876","username":"test","password":""}}`},
		{"--rpcd", "get_basic", `{"ubus_rpc_session":"test","unknown":1}`, `{"unknown":1}`},
		{"--stdin", "get_basic", `{"ubus_rpc_session":"test"}`, `{"ubus_rpc_session":"test"}`},
	} {
		if err := runRPC([]string{"--socket", socket, tc.option, tc.method}, strings.NewReader(tc.input), io.Discard); err != nil {
			t.Fatal(err)
		}
		got := <-requests
		if got.method != tc.method || string(got.params) != tc.want {
			t.Errorf("转发 %s %s 得到 %s %s", tc.option, tc.method, got.method, got.params)
		}
	}
}

func TestRunRPC_ApplicationErrorStillPrintsAndSucceeds(t *testing.T) {
	socket, requests := startTestRPCServer(t)
	var output bytes.Buffer
	if err := runRPC([]string{"--socket", socket, "fail"}, nil, &output); err != nil {
		t.Fatalf("应用错误应交给调用方读取: %v", err)
	}
	<-requests
	if !strings.Contains(output.String(), `"code":"conflict"`) {
		t.Fatalf("输出 = %q", output.String())
	}
}

func TestRunRPC_RejectsUnknownOptionAndMissingMethod(t *testing.T) {
	var output bytes.Buffer
	if err := runRPC([]string{"--socket"}, nil, &output); err == nil {
		t.Fatal("缺少 socket 路径应失败")
	}
	if err := runRPC([]string{"--unknown", "status"}, nil, &output); err == nil {
		t.Fatal("未知选项应失败")
	}
	if err := runRPC([]string{"--socket", "x"}, nil, &output); err == nil {
		t.Fatal("缺少方法应失败")
	}
}

func TestRunRPC_EmptyStdinSendsNoParams(t *testing.T) {
	socket, requests := startTestRPCServer(t)
	var output bytes.Buffer
	if err := runRPC([]string{"--socket", socket, "--stdin", "status"}, strings.NewReader(""), &output); err != nil {
		t.Fatalf("runRPC: %v", err)
	}
	request := <-requests
	if request.method != "status" || len(request.params) != 0 {
		t.Fatalf("请求 = %+v", request)
	}
}

func TestRunRPC_TransportFailure(t *testing.T) {
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	var output bytes.Buffer
	if err := runRPC([]string{"--socket", dir + "/missing.sock", "status"}, nil, &output); err == nil {
		t.Fatal("套接字不存在应失败")
	}
}

func TestVersionConstant(t *testing.T) {
	if strings.TrimSpace(version) == "" {
		t.Fatal("version 不能为空")
	}
}
