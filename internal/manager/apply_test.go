package manager

import (
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func TestManager_ApplyConfig_RiskAcknowledgementAndDiagnose(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	beforeCount := env.nft.appliedCount()
	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	candidate := current.Config
	candidate.Devices = append(candidate.Devices, testDevice("测试设备", "example.com"))
	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: false,
	})
	if rpcErr == nil || rpcErr.Code != CodeRiskAcknowledgement || code != 409 {
		t.Fatalf("未确认风险时 code=%d err=%+v", code, rpcErr)
	}
	status, _, _ := callRPC[Status](t, env.rpc, "status", nil)
	if status.Revision != 1 || len(status.Devices) != 0 {
		t.Fatalf("风险拒绝后状态 = revision:%d devices:%d", status.Revision, len(status.Devices))
	}
	if env.nft.appliedCount() != beforeCount {
		t.Fatal("风险拒绝后仍应用了 nft")
	}

	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: true,
	})
	if rpcErr != nil || code != 200 {
		t.Fatalf("确认风险后 code=%d err=%+v", code, rpcErr)
	}
	if result.Revision != 2 || len(result.Config.Devices) != 1 || result.Config.Devices[0].MAC != testDeviceMAC {
		t.Fatalf("应用结果 = %+v", result)
	}
	spec, ok := env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 || spec.Devices[0].MAC.String() != testDeviceMAC || !spec.Devices[0].CaptureActive {
		t.Fatalf("nft 规则 = %+v", spec)
	}
	status, _, _ = callRPC[Status](t, env.rpc, "status", nil)
	if status.Revision != 2 || len(status.Devices) != 1 || status.Listeners != 1 || status.NFT.ActiveDevices != 1 {
		t.Fatalf("应用后状态 = %+v", status)
	}
	if !hasRisk(status.Risks, "emudhra_disabled") {
		t.Fatalf("缺少 emudhra_disabled 风险: %+v", status.Risks)
	}
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(status.Devices[0].ProxyPort)), time.Second)
	if err != nil {
		t.Fatalf("设备代理端口未监听: %v", err)
	}
	_ = connection.Close()

	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: true,
	})
	if rpcErr == nil || rpcErr.Code != CodeRevisionConflict || code != 409 {
		t.Fatalf("旧版本提交 code=%d err=%+v", code, rpcErr)
	}

	diagnosed, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
		DeviceMAC:     testDeviceMAC,
		DestinationIP: "93.184.216.34",
		Port:          443,
		SNI:           "example.com",
	})
	if rpcErr != nil || code != 200 {
		t.Fatalf("diagnose code=%d err=%+v", code, rpcErr)
	}
	if diagnosed.Path != PathMITMTLS || !diagnosed.PolicyHit || diagnosed.Host != "example.com" || diagnosed.HostSource != string(flow.HostSourceSNI) {
		t.Fatalf("diagnose 命中策略 = %+v", diagnosed)
	}
	diagnosed, rpcErr, _ = callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
		DeviceMAC:     testDeviceMAC,
		DestinationIP: "198.18.0.1",
		Port:          443,
	})
	if rpcErr != nil || diagnosed.Path != PathClose || diagnosed.Reason == "" {
		t.Fatalf("diagnose 缺失映射 = %+v err=%+v", diagnosed, rpcErr)
	}
}

func TestManager_ApplyConfig_RollbackOnRuleAndNFTFailure(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Devices = append(cfg.Devices, testDevice("原始设备", "example.com"))
	env := startTestManager(t, cfg)
	compiled := env.m.currentCompiled()
	mapping, err := env.m.catalog.Allocate(compiled, testDeviceMAC, "example.com", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("创建 fake 映射: %v", err)
	}
	appliedBefore := env.nft.appliedCount()
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	bad := current.Config
	bad.Devices[0].Policies = nil
	bad.Network.ExcludeCIDRs = []string{bad.DNS.FakePrefix}
	_, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           bad,
	})
	if rpcErr == nil || rpcErr.Code != CodeApplyFailed || code != 500 {
		t.Fatalf("排除网段冲突 code=%d err=%+v", code, rpcErr)
	}
	if env.nft.appliedCount() != appliedBefore {
		t.Fatal("规则生成失败后仍应用了 nft")
	}
	restored, found := env.m.catalog.LookupByFakeIP(testDeviceMAC, mapping.FakeIP)
	if !found || restored.LeaseUntil != nil {
		t.Fatalf("事务回滚后映射 = %+v, found=%v", restored, found)
	}
	fileConfig, err := config.LoadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取回滚后的配置: %v", err)
	}
	if fileConfig.Revision != current.Revision || len(fileConfig.Devices) != 1 || len(fileConfig.Devices[0].Policies) != 1 || fileConfig.Devices[0].Policies[0] != "example.com" {
		t.Fatalf("回滚后的配置文件 = %+v", fileConfig)
	}
	status, _, _ := callRPC[Status](t, env.rpc, "status", nil)
	if status.Revision != current.Revision || status.LastApply.RolledBack != true || status.LastApply.Error == "" {
		t.Fatalf("回滚后状态 = %+v", status)
	}

	afterRollback, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("重新读取配置: %+v", rpcErr)
	}
	rename := afterRollback.Config
	rename.Devices[0].Name = "改名设备"
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           rename,
	})
	if rpcErr != nil || code != 200 || result.Revision != current.Revision+1 {
		t.Fatalf("回滚后正常提交 code=%d err=%+v result=%+v", code, rpcErr, result)
	}
	appliedBefore = env.nft.appliedCount()
	env.nft.setApplyError(errors.New("nft boom"))
	failing := result.Config
	failing.Devices[0].Name = "不应生效"
	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: result.Revision,
		Config:           failing,
	})
	if rpcErr == nil || rpcErr.Code != CodeApplyFailed || code != 500 {
		t.Fatalf("nft 失败 code=%d err=%+v", code, rpcErr)
	}
	if env.nft.appliedCount() != appliedBefore {
		t.Fatal("nft 失败后仍追加了成功记录")
	}
	fileConfig, err = config.LoadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取 nft 失败后的配置: %v", err)
	}
	if fileConfig.Revision != result.Revision || fileConfig.Devices[0].Name != "改名设备" {
		t.Fatalf("nft 失败后配置未回滚: %+v", fileConfig.Devices)
	}
	restored, found = env.m.catalog.LookupByFakeIP(testDeviceMAC, mapping.FakeIP)
	if !found || restored.LeaseUntil != nil {
		t.Fatalf("nft 失败后映射未回滚: %+v", restored)
	}
	status, _, _ = callRPC[Status](t, env.rpc, "status", nil)
	if status.NFT.LastError != "nft boom" || !status.LastApply.RolledBack {
		t.Fatalf("nft 失败状态 = %+v", status.NFT)
	}
}

func TestManager_ApplyConfig_PreservesSecretAndRejectsUnknownPassword(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Upstreams = []config.Upstream{{
		ID:       "local-upstream",
		Name:     "本地上游",
		Scheme:   config.SchemeHTTP,
		Host:     "127.0.0.1",
		Port:     3128,
		Username: "user",
		Password: "secret-password",
	}}
	env := startTestManager(t, cfg)
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	if len(current.Config.Upstreams) != 1 || current.Config.Upstreams[0].Password != "" || !current.Config.Upstreams[0].PasswordSet {
		t.Fatalf("脱敏配置 = %+v", current.Config.Upstreams)
	}
	candidate := current.Config
	candidate.Upstreams[0].Name = "改名上游"
	_, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	})
	if rpcErr != nil || code != 200 {
		t.Fatalf("保留密钥提交 code=%d err=%+v", code, rpcErr)
	}
	stored, err := config.LoadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取配置: %v", err)
	}
	if len(stored.Upstreams) != 1 || stored.Upstreams[0].Password != "secret-password" || stored.Upstreams[0].Name != "改名上游" {
		t.Fatalf("落盘密钥丢失: %+v", stored.Upstreams)
	}

	second, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("再次 get_config: %+v", rpcErr)
	}
	bad := second.Config
	bad.Upstreams = append(bad.Upstreams, config.Upstream{
		ID:          "new-upstream",
		Name:        "新上游",
		Scheme:      config.SchemeHTTP,
		Host:        "127.0.0.1",
		Port:        3129,
		PasswordSet: true,
	})
	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: second.Revision,
		Config:           bad,
	})
	if rpcErr == nil || rpcErr.Code != CodeInvalidConfig || code != 400 {
		t.Fatalf("未知密钥提交 code=%d err=%+v", code, rpcErr)
	}
	status, _, _ := callRPC[Status](t, env.rpc, "status", nil)
	if status.Revision != second.Revision {
		t.Fatalf("非法密钥提交后 revision = %d", status.Revision)
	}
}

func hasRisk(risks []riskStatus, code string) bool {
	for _, risk := range risks {
		if risk.Code == code {
			return true
		}
	}
	return false
}
