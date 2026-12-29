'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

// 与后端 config 校验上限对应，确保 get_flow 详情体积可控。
var MAX_SNI_READ_LIMIT = 32 * 1024;
var MAX_BODY_SAMPLE_MAX = 128 * 1024;
// 与后端 config.MinMCPTokenBytes 对齐；生成 256 位随机令牌并以十六进制表示。
var MIN_MCP_TOKEN_BYTES = 16;
var MCP_TOKEN_RANDOM_BYTES = 32;

function intValue(input, label) {
	var text = String(input.value === undefined || input.value === null ? '' : input.value).trim();
	if (!/^-?\d+$/.test(text))
		throw new Error(label + ' 必须是整数');
	var value = parseInt(text, 10);
	if (!isFinite(value))
		throw new Error(label + ' 非法');
	return value;
}

function requiredText(input, label) {
	var value = String(input.value === undefined || input.value === null ? '' : input.value).trim();
	if (!value)
		throw new Error(label + ' 不能为空');
	return value;
}

function ensureObject(parent, key) {
	if (!parent[key] || typeof(parent[key]) !== 'object')
		parent[key] = {};
	return parent[key];
}

function generateMCPToken() {
	var cryptoApi = typeof crypto !== 'undefined' ? crypto : null;
	if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function')
		throw new Error('浏览器不支持安全随机数，无法生成令牌');
	var bytes = new Uint8Array(MCP_TOKEN_RANDOM_BYTES);
	cryptoApi.getRandomValues(bytes);
	return Array.prototype.map.call(bytes, function(value) {
		return ('0' + value.toString(16)).slice(-2);
	}).join('');
}

function describeMCPStatus(config, runtime) {
	var running = !!(runtime && runtime.running);
	var restart = !!(runtime && runtime.restart_required);
	if (!config.enabled && !running)
		return '未启用';
	if (running && !restart)
		return '监听中：' + runtime.listen;
	var parts = [running ? '当前监听：' + runtime.listen : '当前未监听'];
	if (restart)
		parts.push('配置变化需重启服务后生效');
	if (runtime.last_error)
		parts.push('最近错误：' + runtime.last_error);
	return parts.join('；');
}

function parseMCPListen(raw) {
	var match = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/.exec(String(raw || '').trim());
	if (!match)
		return null;
	var port = parseInt(match[2], 10);
	if (!isFinite(port) || port < 1 || port > 65535)
		return null;
	return { host: match[1], port: port };
}

function mcpTutorialEndpoint(mcp, runtime) {
	var listen = (runtime.running && !runtime.restart_required ? runtime.listen : '') || mcp.listen || runtime.listen;
	var parsed = parseMCPListen(listen);
	if (!parsed)
		return { url: 'http://<路由器 LAN IP>:<MCP 端口>/mcp', needsLAN: true, loopbackOnly: false };
	var host = parsed.host;
	if (host === '0.0.0.0') {
		var pageHost = String((window.location && window.location.hostname) || '');
		if (!pageHost || common.isLoopbackHost(pageHost) || pageHost.indexOf(':') >= 0) {
			host = '<路由器 LAN IP>';
		} else {
			host = pageHost;
		}
	}
	return {
		url: 'http://' + host + ':' + parsed.port + '/mcp',
		needsLAN: host === '<路由器 LAN IP>',
		loopbackOnly: host !== '<路由器 LAN IP>' && common.isLoopbackHost(host)
	};
}

function mcpGuideBlock(title, code, copyLabel) {
	var copy = common.button(copyLabel, {}, function() {
		common.copyWithFeedback(code, '已复制：' + title);
	});
	return E('div', { 'class': 'cp-guide-copy' }, [
		E('div', { 'class': 'cp-guide-copy-head' }, [
			E('h4', {}, title),
			copy
		]),
		E('pre', { 'class': 'cp-pre' }, [ code ])
	]);
}

function buildMCPGuide(mcp, runtime) {
	var endpoint = mcpTutorialEndpoint(mcp, runtime);
	var bearer = 'Bearer <MCP 令牌>';
	var authHeader = 'Authorization: ' + bearer;
	var claudeCommand = 'claude mcp add --transport http capture-proxy ' + endpoint.url + ' \\\n  --header "' + authHeader + '"';
	var cursorConfig = JSON.stringify({
		mcpServers: {
			'capture-proxy': {
				url: endpoint.url,
				headers: { Authorization: bearer }
			}
		}
	}, null, 2);
	var notes = [];
	if (!mcp.enabled)
		notes.push('MCP 当前未启用：先勾选“启用 MCP”、设置访问令牌并保存；启用状态或监听地址变化后需执行 /etc/init.d/capture-proxy restart 重启 manager。');
	else if (!runtime.running || runtime.restart_required)
		notes.push('MCP 当前未监听或配置尚未生效：请保存后执行 /etc/init.d/capture-proxy restart 重启 manager，再让客户端连接；重启后需重新登录。');
	if (endpoint.needsLAN)
		notes.push('当前页面无法确定 AI 所在机器可达的 IPv4 地址；请把地址中的 <路由器 LAN IP> 替换为路由器 LAN IPv4。');
	if (endpoint.loopbackOnly)
		notes.push('当前监听地址是回环地址，只有 AI 与路由器在同一台机器上时才能访问；跨机器请在监听地址和客户端地址中使用路由器 LAN IPv4，并限制防火墙来源。');
	if (runtime.last_error)
		notes.push('最近监听错误：' + runtime.last_error);

	var addressCopy = common.button('复制地址', {}, function() {
		common.copyWithFeedback(endpoint.url, 'MCP 客户端接入地址已复制');
	});
	return E('details', { 'class': 'cp-mcp-guide' }, [
		E('summary', {}, 'MCP 接入教程'),
		E('p', {}, 'MCP 使用独立的 Streamable HTTP 端口，不是控制台的 /api/rpc 地址。可按以下步骤为 AI 客户端接入只读抓包分析。'),
		E('div', { 'class': 'cp-guide-endpoint' }, [
			E('div', { 'class': 'cp-guide-copy-head' }, [
				E('h4', {}, 'Streamable HTTP 地址'),
				addressCopy
			]),
			E('code', { 'class': 'cp-cert-link' }, [ endpoint.url ])
		]),
		E('p', {}, '认证请求头：' + authHeader + '。使用客户端的“Bearer 令牌”字段时只填原始令牌，不要带 Bearer 前缀；两种方式不要同时使用。'),
		notes.length ? E('ul', { 'class': 'cp-guide-errors' }, notes.map(function(note) {
			return E('li', {}, note);
		})) : null,
		E('ol', { 'class': 'cp-guide-steps' }, [
			E('li', {}, [
				'确认 MCP 已启用、令牌已保存；启用状态或监听地址变化后执行 ',
				E('code', {}, '/etc/init.d/capture-proxy restart'),
				' 重启 manager，重启后需重新登录。'
			]),
			E('li', {}, '在支持 Streamable HTTP 且能自定义请求头或 Bearer 令牌的 AI 客户端中新增 MCP 服务器。'),
			E('li', {}, '连接后应看到六个只读工具：status（服务概览）、devices（设备）、clients（局域网客户端）、plugins（插件）、flows（请求检索、详情与统计）和 diagnose（本地路径诊断）。'),
			E('li', {}, '在 AI 中验证：“先调用 status 和 devices，再用 flows list 列出最近 5 条抓包记录。”随后可用 flows get 读取详情、flows stats 汇总全部匹配结果，并用 devices 中的设备 MAC 和目标 IP/端口调用 diagnose；必要时用 clients 与 plugins 查看客户端和插件目录。'),
			E('li', {}, '若防火墙已收紧，或 AI 经 VPN/内网隧道访问，只放行该 AI 或隧道来源地址到该 TCP 端口；不要把端口暴露到公网。')
		]),
		mcpGuideBlock('Claude Code 命令', claudeCommand, '复制 Claude Code 命令'),
		mcpGuideBlock('Cursor 配置（.cursor/mcp.json）', cursorConfig, '复制 Cursor 配置'),
		E('p', {}, 'DSH Connectors（插件页的“连接器”标签；若未显示，先在“实验性插件”下启用“连接器”）：添加 MCP 服务器，连接方式选择 URL，URL 填上方地址；认证选择“Bearer 令牌”并填原始令牌。只有认证选择“无”时才在“请求头”中添加完整的 Authorization；保存后可用“测试连接”验证，连接成功后应看到上述六个只读工具。'),
		E('p', { 'class': 'cp-muted' }, '已保存的令牌不会回显，教程中的占位符 <MCP 令牌> 不能直接使用。忘记令牌时，在“访问令牌”处重新生成并保存，再更新客户端。监听已按配置生效时，修改令牌立即影响鉴权；停用 MCP 立即拒绝请求，但释放监听需要重启；启用状态下不能清空令牌，须先停用并保存。'),
		E('p', { 'class': 'cp-muted' }, '客户端只支持旧式 SSE 或 stdio、无法设置 Bearer 请求头时，不能直接接入。MCP 为 HTTP 明文，只应在可信内网使用；令牌可读取保留期内全部 flow 的头部和正文样本。'),
		E('ul', { 'class': 'cp-guide-errors' }, [
			E('li', {}, '401：MCP 已停用、监听地址变更后尚未重启，或令牌不一致/客户端仍在使用旧令牌。已保存令牌不会回显；无法确认时重新生成并保存，再更新客户端。'),
			E('li', {}, '连接被拒绝或超时：确认监听状态和重启提示、客户端使用的路由器 LAN IP、端口以及防火墙来源限制；不要用 0.0.0.0 作为客户端地址。'),
			E('li', {}, '400：客户端需支持 Streamable HTTP，并发送兼容的 Accept（application/json, text/event-stream）与合法 JSON-RPC 报文。'),
			E('li', {}, '415：请求的 Content-Type 不是 application/json；客户端必须使用 MCP 的 POST JSON。'),
			E('li', {}, '连接成功但没有记录：先在 Flows 页确认有保留期内的抓包记录，并检查 AI 的 list 过滤条件。')
		])
	]);
}

CP.views.define('settings', {
	load: function() {
		return this.fetch().catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetch: function() {
		return Promise.all([ common.call('status', {}), common.getConfig() ]).then(function(res) {
			return { status: res[0], config: res[1].config, revision: res[1].revision };
		});
	},

	refresh: function() {
		var self = this;
		return this.fetch().then(function(data) {
			self.store = data;
			self.draw();
		}, function(err) {
			throw common.notifyError(err);
		});
	},

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page' });

		if (data.error) {
			dom.content(this.root, [
				E('h2', {}, '设置'),
				E('p', { 'class': 'cp-warn' }, [ '读取配置失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}

		this.store = data;
		this.draw();
		return this.root;
	},

	draw: function() {
		dom.content(this.root, this.build());
	},

	build: function() {
		var self = this;
		var config = this.store.config || {};
		var status = this.store.status || {};
		var network = config.network || {};
		var dns = config.dns || {};
		var proxy = config.proxy || {};
		var limits = config.limits || {};
		var flows = config.flows || {};
		var mcp = config.mcp || {};
		var mcpStatus = status.mcp || {};
		var plugins = config.plugins || {};
		var emudhra = plugins.emudhra_guard || {};
		var ca = status.ca || {};

		this.lanInput = common.input(network.lan_interface || '');
		this.excludeInput = common.textarea(common.textLines(network.exclude_cidrs || []), { 'rows': 4, 'placeholder': '每行一个 IPv4 CIDR，例如 192.168.1.0/24' });

		this.fakePrefixInput = common.input(dns.fake_prefix || '');
		this.fakeTtlInput = common.input(dns.fake_ttl || '');
		this.negativeTtlInput = common.input(dns.negative_ttl || '');
		this.dnsPortBaseInput = common.numberInput(dns.port_base);

		this.proxyPortBaseInput = common.numberInput(proxy.port_base);
		this.sniTimeoutInput = common.input(proxy.sni_read_timeout || '');
		this.sniLimitInput = common.numberInput(proxy.sni_read_limit, { min: 1, max: MAX_SNI_READ_LIMIT });

		this.portsContainer = E('div', {});
		this.portRows = [];
		(proxy.capture_ports || []).forEach(function(entry) {
			self.appendPortRow(entry, entry.port, entry.protocol);
		});
		var addPortButton = common.button('添加捕获端口', { 'class': 'cbi-button-add' }, function() {
			self.appendPortRow(null, '', 'http');
		});

		this.wsIdleInput = common.input(limits.websocket_idle_timeout || '');
		this.maxDevicesInput = common.numberInput(limits.max_devices);
		this.maxConnsPerDeviceInput = common.numberInput(limits.max_connections_per_device);
		this.maxConnsTotalInput = common.numberInput(limits.max_connections_total);
		this.maxH2StreamsInput = common.numberInput(limits.max_h2_streams_per_connection);
		this.maxDnsQpsInput = common.numberInput(limits.max_dns_queries_per_second);
		this.flowQueueInput = common.numberInput(limits.flow_queue_size);
		this.dialTimeoutInput = common.input(limits.dial_timeout || '');

		this.flowRetentionInput = common.input(flows.retention || '');
		this.bodySampleMaxInput = common.numberInput(flows.body_sample_max, { min: 0, max: MAX_BODY_SAMPLE_MAX });

		this.mcpEnabledInput = common.checkbox(mcp.enabled);
		this.mcpListenInput = common.input(mcp.listen || '', {
			placeholder: 'IPv4 地址:端口'
		});
		this.mcpTokenInput = common.input('', {
			placeholder: mcp.token_set ? '已设置令牌，留空保持不变' : '至少 ' + MIN_MCP_TOKEN_BYTES + ' 个 RFC 6750 令牌字符',
			autocomplete: 'off',
			spellcheck: 'false'
		});
		var hasSavedToken = !!mcp.token_set;
		this.mcpClearTokenInput = hasSavedToken ? common.checkbox(false, {
			'click': function(ev) {
				var checked = !!ev.currentTarget.checked;
				self.mcpTokenInput.disabled = checked;
				if (checked)
					self.mcpTokenInput.value = '';
			}
		}) : null;
		var generateTokenButton = common.button('生成令牌', {}, function(ev) {
			common.press(ev.currentTarget, function() {
				if (self.mcpClearTokenInput && self.mcpClearTokenInput.checked) {
					self.mcpClearTokenInput.checked = false;
					self.mcpTokenInput.disabled = false;
				}
				self.mcpTokenInput.value = generateMCPToken();
			});
		});

		this.pluginsDefaultInput = common.checkbox(plugins.default_enabled);
		this.emudhraDefaultInput = common.checkbox(emudhra.default_enabled);

		var saveTop = common.button('保存并应用', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.save(); });
		});
		var saveBottom = common.button('保存并应用', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.save(); });
		});
		function refreshHandler(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		}
		var refreshTop = common.button('放弃修改并重新加载', {}, refreshHandler);
		var refreshBottom = common.button('放弃修改并重新加载', {}, refreshHandler);

		var downloadCa = common.button('下载 CA 根证书', {}, function(ev) {
			common.press(ev.currentTarget, function() {
				return common.call('ca_cert', {}).then(function(result) {
					if (!result || !result.pem)
						throw new Error('ca_cert 未返回 PEM');
					common.downloadText('capture-proxy-ca.pem', result.pem, 'application/x-pem-file');
					common.notify('info', 'CA 根证书下载已开始。');
				});
			});
		});
		var scanCa = common.button('扫码下载 CA 根证书', {}, function(ev) {
			common.press(ev.currentTarget, function() {
				return common.openCertificateQR(ev.currentTarget);
			});
		});

		var mcpRows = [
			common.formRow('启用 MCP', this.mcpEnabledInput, '六个只读分析工具：抓包概览、设备、客户端、插件、flows 与诊断，需 Bearer 令牌。'),
			common.formRow('监听地址', this.mcpListenInput, 'IPv4 host:port；默认仅回环。供局域网 AI 直连时改为局域网可路由的 IPv4 地址或通配地址，并自行限制防火墙来源。'),
			common.formRow('访问令牌', E('div', {}, [
				this.mcpTokenInput,
				generateTokenButton
			]), '令牌只写不回显，至少 ' + MIN_MCP_TOKEN_BYTES + ' 个 RFC 6750 令牌字符；监听已生效时修改立即影响鉴权。保存时生成新的随机令牌更可靠。')
		];
		if (hasSavedToken)
			mcpRows.push(common.formRow('清除已保存令牌', this.mcpClearTokenInput, '勾选后提交空令牌并清除已保存令牌；启用 MCP 时须先关闭启用并保存。'));
		mcpRows.push(common.formRow('运行状态', E('span', {}, [ describeMCPStatus(mcp, mcpStatus) ]), '启用或监听地址变化需重启服务；监听已生效时修改令牌立即影响鉴权，停用 MCP 立即拒绝请求但释放监听需重启。HTTP 明文传输，只应在可信内网使用。'));
		mcpRows.push(buildMCPGuide(mcp, mcpStatus));

		var nodes = [
			E('h2', {}, '设置'),
			E('p', {}, '所有配置项通过 get_config 完整读取、保存时完整提交整个 config 对象；未知字段会被服务端拒绝。时间字段为 Go duration 文本（如 30s、24h、10m），由服务端校验。'),
			E('p', { 'class': 'cp-muted' }, '捕获总开关、Web 监听地址、管理员用户名与密码不在本页修改；请在 LuCI 的“服务 → 抓包代理”页面中管理。'),
			E('div', { 'class': 'cp-actions' }, [ saveTop, refreshTop ]),

			common.section('网络', [
				common.formRow('LAN 接口', this.lanInput, 'nft 规则只处理从该接口进入的选中设备流量，例如 br-lan。'),
				common.formRow('排除网段', this.excludeInput, '每行一个 IPv4 CIDR；目的地址命中排除网段的 TCP 捕获与 QUIC 拒绝不生效，DNS 规则不受此限制。')
			]),

			common.section('DNS 与 fake 池', [
				common.formRow('fake 前缀', this.fakePrefixInput, 'IPv4 CIDR，例如 198.18.0.0/16。'),
				common.formRow('fake TTL', this.fakeTtlInput, 'Go duration，例如 30s；残留租约有效期同此值。'),
				common.formRow('负缓存 TTL', this.negativeTtlInput, 'Go duration，例如 0s 或 60s；用于 AAAA/SVCB/HTTPS 的 NODATA。'),
				common.formRow('DNS 端口基址', this.dnsPortBaseInput, '每设备 DNS 本地端口基址，按槽位递增。')
			]),

			common.section('代理与捕获端口', [
				common.formRow('代理端口基址', this.proxyPortBaseInput, '每设备透明代理本地端口基址，按槽位递增。'),
				common.formRow('SNI 读取超时', this.sniTimeoutInput, 'Go duration，例如 5s。'),
				common.formRow('SNI 读取上限', this.sniLimitInput, 'ClientHello、MITM HTTP 请求头与上游响应头读取的最大缓存字节数；上限 ' + MAX_SNI_READ_LIMIT + ' 字节。'),
				common.formRow('捕获端口', this.portsContainer, 'protocol 只能是 http 或 tls；同一端口不得声明两种协议。'),
				E('div', { 'class': 'cp-actions' }, [ addPortButton ])
			]),

			common.section('资源限制', [
				common.formRow('WebSocket 空闲超时', this.wsIdleInput, 'Go duration，例如 10m。'),
				common.formRow('最大设备数', this.maxDevicesInput),
				common.formRow('单设备最大连接数', this.maxConnsPerDeviceInput),
				common.formRow('全局最大连接数', this.maxConnsTotalInput),
				common.formRow('单连接最大 H2 流数', this.maxH2StreamsInput),
				common.formRow('单设备 DNS QPS', this.maxDnsQpsInput),
				common.formRow('Flow 队列上限', this.flowQueueInput, '修改后需重启 manager 生效（运行时只更新 flow retention）。'),
				common.formRow('拨号超时', this.dialTimeoutInput, 'Go duration，例如 10s。')
			]),

			common.section('Flows', [
				common.formRow('保留期', this.flowRetentionInput, 'Go duration，例如 24h。'),
				common.formRow('正文采样上限', this.bodySampleMaxInput, '请求与响应各自最多采样的字节数；0 表示不采样；上限 ' + MAX_BODY_SAMPLE_MAX + ' 字节。')
			]),

			common.section('MCP 只读分析', mcpRows),

			common.section('插件默认', [
				common.formRow('除 eMudhra 外的插件默认启用', this.pluginsDefaultInput, '未在设备上覆盖启用状态时生效。'),
				common.formRow('eMudhra 安全基线默认启用', this.emudhraDefaultInput, '关闭会使继承该默认值的设备变为风险设备，保存时服务端会要求确认风险并返回设备列表。'),
				E('p', { 'class': 'cp-muted' }, '插件清单、可用性与构建标签在“插件”页查看；按设备覆盖在“设备”页编辑。')
			]),

			common.section('CA 根证书', [
				common.kvTable([
					[ 'SHA-256 指纹', E('span', { 'class': 'cp-code' }, [ ca.fingerprint_sha256 || '—' ]) ],
					[ '主体', ca.subject || '—' ],
					[ '生效时间', common.formatTime(ca.not_before) ],
					[ '失效时间', common.formatTime(ca.not_after) ]
				]),
				E('div', { 'class': 'cp-actions' }, [ downloadCa, scanCa ]),
				E('p', { 'class': 'cp-muted' }, '扫码链接仅用于下载根证书、短时有效，并在重新申请、退出登录、Web 凭据变化或重启 manager 后失效。客户端必须信任该 CA。')
			]),

			E('div', { 'class': 'cp-actions' }, [ saveBottom, refreshBottom ])
		];

		return nodes;
	},

	appendPortRow: function(original, port, protocol) {
		var self = this;
		var portInput = common.numberInput(port, { min: 1, max: 65535, placeholder: '端口' });
		var protocolSelect = common.select([
			{ value: 'http', label: 'http' },
			{ value: 'tls', label: 'tls' }
		], protocol || 'http');
		var rowNode = E('div', { 'class': 'cp-actions cp-port-row' });
		var row = { original: original, portInput: portInput, protocolSelect: protocolSelect, node: rowNode };
		var removeButton = common.button('移除', { 'class': 'cbi-button-remove' }, function() {
			var index = self.portRows.indexOf(row);
			if (index >= 0)
				self.portRows.splice(index, 1);
			if (rowNode.parentNode)
				rowNode.parentNode.removeChild(rowNode);
		});

		rowNode.appendChild(portInput);
		rowNode.appendChild(protocolSelect);
		rowNode.appendChild(removeButton);
		this.portRows.push(row);
		this.portsContainer.appendChild(rowNode);
	},

	collect: function() {
		var config = this.store.config || {};
		var cfg = common.clone(config);

		var network = ensureObject(cfg, 'network');
		network.lan_interface = this.lanInput.value.trim();
		network.exclude_cidrs = common.parseLines(this.excludeInput.value);

		var dns = ensureObject(cfg, 'dns');
		dns.fake_prefix = requiredText(this.fakePrefixInput, 'fake 前缀');
		dns.fake_ttl = requiredText(this.fakeTtlInput, 'fake TTL');
		dns.negative_ttl = requiredText(this.negativeTtlInput, '负缓存 TTL');
		dns.port_base = intValue(this.dnsPortBaseInput, 'DNS 端口基址');

		var proxy = ensureObject(cfg, 'proxy');
		proxy.port_base = intValue(this.proxyPortBaseInput, '代理端口基址');
		proxy.sni_read_timeout = requiredText(this.sniTimeoutInput, 'SNI 读取超时');
		proxy.sni_read_limit = intValue(this.sniLimitInput, 'SNI 读取上限');
		proxy.capture_ports = this.portRows.map(function(row) {
			var entry = row.original ? common.clone(row.original) : {};
			entry.port = intValue(row.portInput, '捕获端口');
			entry.protocol = row.protocolSelect.value;
			return entry;
		});

		var limits = ensureObject(cfg, 'limits');
		limits.websocket_idle_timeout = requiredText(this.wsIdleInput, 'WebSocket 空闲超时');
		limits.max_devices = intValue(this.maxDevicesInput, '最大设备数');
		limits.max_connections_per_device = intValue(this.maxConnsPerDeviceInput, '单设备最大连接数');
		limits.max_connections_total = intValue(this.maxConnsTotalInput, '全局最大连接数');
		limits.max_h2_streams_per_connection = intValue(this.maxH2StreamsInput, '单连接最大 H2 流数');
		limits.max_dns_queries_per_second = intValue(this.maxDnsQpsInput, '单设备 DNS QPS');
		limits.flow_queue_size = intValue(this.flowQueueInput, 'Flow 队列上限');
		limits.dial_timeout = requiredText(this.dialTimeoutInput, '拨号超时');

		var flows = ensureObject(cfg, 'flows');
		flows.retention = requiredText(this.flowRetentionInput, 'Flows 保留期');
		flows.body_sample_max = intValue(this.bodySampleMaxInput, '正文采样上限');

		var mcp = ensureObject(cfg, 'mcp');
		mcp.enabled = !!this.mcpEnabledInput.checked;
		mcp.listen = requiredText(this.mcpListenInput, 'MCP 监听地址');
		var mcpToken = String(this.mcpTokenInput.value || '').trim();
		var mcpClearToken = !!(this.mcpClearTokenInput && this.mcpClearTokenInput.checked);
		if (mcpClearToken) {
			mcp.token = '';
			mcp.token_set = false;
		} else if (mcpToken) {
			if (!/^[A-Za-z0-9._~+/-]+=*$/.test(mcpToken))
				throw new Error('MCP 令牌包含非法字符');
			if (mcpToken.length < MIN_MCP_TOKEN_BYTES)
				throw new Error('MCP 令牌至少需要 ' + MIN_MCP_TOKEN_BYTES + ' 个字符');
			mcp.token = mcpToken;
			mcp.token_set = false;
		} else {
			mcp.token = '';
		}
		if (mcp.enabled && !mcp.token && !mcp.token_set)
			throw new Error('启用 MCP 前必须设置访问令牌');

		var plugins = ensureObject(cfg, 'plugins');
		plugins.default_enabled = !!this.pluginsDefaultInput.checked;
		var emudhra = ensureObject(plugins, 'emudhra_guard');
		emudhra.default_enabled = !!this.emudhraDefaultInput.checked;

		return cfg;
	},

	save: function() {
		var self = this;
		var candidate = this.collect();
		var currentMCP = (this.store.config || {}).mcp || {};
		var nextMCP = candidate.mcp || {};
		var mcpRestartNeeded = !!currentMCP.enabled !== !!nextMCP.enabled ||
			(!!currentMCP.enabled && !!nextMCP.enabled && (currentMCP.listen || '') !== (nextMCP.listen || ''));
		return common.saveConfig(this.store, candidate, {
			successMessage: mcpRestartNeeded ? '设置已保存；MCP 启用或监听地址变更需重启服务后生效' : '设置已保存并应用',
			onApplied: function() { return self.refresh(); },
			onConflictReload: function() { return self.refresh(); }
		});
	}
});
})(window.CaptureProxy);
