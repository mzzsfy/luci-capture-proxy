'use strict';
'require view';
'require ui';
'require dom';
'require view.capture-proxy.common as common';

var PATH_LABELS = {
	close: '关闭连接',
	raw: '原始直通',
	mitm_tls: 'TLS MITM',
	mitm_http: 'HTTP MITM',
	dns: 'DNS 重定向',
	not_captured: '不捕获'
};

var PATH_BADGES = {
	close: 'error',
	raw: 'warn',
	mitm_tls: 'ok',
	mitm_http: 'ok',
	dns: 'ok',
	not_captured: 'warn'
};

var HOST_SOURCE_LABELS = {
	fake: 'fake 映射',
	sni: 'TLS SNI',
	host: 'HTTP Host/authority',
	ip_san: 'IP-SAN'
};

function defaultForm(config) {
	var devices = (config && config.devices) || [];
	return {
		device_mac: devices.length ? devices[0].mac : '',
		destination_ip: '',
		port: '443',
		sni: '',
		host: '',
		method: 'GET',
		alpn: 'h2,http/1.1',
		ech: false
	};
}

return view.extend({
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

	render: function(data) {
		common.ensureStyle();
		this.root = E('div', { 'class': 'capture-proxy-page' });

		if (data.error) {
			dom.content(this.root, [
				E('h2', {}, '诊断'),
				E('p', { 'class': 'cp-warn' }, [ '读取配置失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}

		this.store = { status: data.status, config: data.config, revision: data.revision };
		this.form = defaultForm(data.config);
		this.result = null;
		this.draw();
		return this.root;
	},

	refresh: function() {
		var self = this;
		return this.fetch().then(function(data) {
			self.store = { status: data.status, config: data.config, revision: data.revision };
			self.form = defaultForm(data.config);
			self.result = null;
			self.draw();
		}, function(err) {
			throw common.notifyError(err);
		});
	},

	draw: function() {
		dom.content(this.root, this.build());
	},

	build: function() {
		var self = this;
		var config = this.store.config || {};
		var devices = config.devices || [];
		var form = this.form;

		this.deviceInput = common.input(form.device_mac, { 'list': 'cp-diagnose-device-list', 'placeholder': '设备 MAC' });
		this.destinationInput = common.input(form.destination_ip, { 'placeholder': '目的 IPv4，例如 93.184.216.34' });
		this.portInput = common.numberInput(form.port, { min: 1, max: 65535 });
		this.sniInput = common.input(form.sni, { 'placeholder': 'TLS SNI，可留空' });
		this.hostInput = common.input(form.host, { 'placeholder': 'HTTP Host 或 :authority，可留空' });
		this.methodInput = common.input(form.method, { 'placeholder': '例如 GET' });
		this.alpnInput = common.input(form.alpn, { 'placeholder': '逗号分隔，例如 h2,http/1.1' });
		this.echInput = common.checkbox(form.ech);

		var deviceList = E('datalist', { 'id': 'cp-diagnose-device-list' }, devices.map(function(device) {
			return E('option', { 'value': device.mac }, [ (device.name || '未命名') + '（' + device.mac + '）' ]);
		}));

		var diagnoseButton = common.button('诊断', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.diagnose(); });
		});
		var resetButton = common.button('重置', {}, function() {
			self.form = defaultForm(self.store.config);
			self.result = null;
			self.draw();
		});

		var resultNodes = [];
		if (this.result)
			resultNodes.push(this.buildResult(this.result));

		return [
			E('h2', {}, '诊断'),
			E('p', {}, '按当前配置与 fake 映射模拟连接分类，不访问网络。输入设备、目的地址与端口、SNI/Host、ALPN 与 ECH 标记后查看路径判定。'),

			common.section('诊断输入', [
				deviceList,
				common.formRow('设备 MAC', this.deviceInput, '可从已配置设备中选择，也可输入任意 MAC 观察“设备未配置”等判定。'),
				common.formRow('目的 IPv4', this.destinationInput),
				common.formRow('目的端口', this.portInput, '53 观察 DNS 重定向；其他端口按 capture_ports 判断协议。'),
				common.formRow('SNI', this.sniInput, 'TLS 路径的连接级主机名。'),
				common.formRow('Host / :authority', this.hostInput, 'HTTP 路径的请求级主机名。'),
				common.formRow('HTTP 方法', this.methodInput, '留空按 GET 处理；HTTP CONNECT 按原始直通判定。'),
				common.formRow('ALPN', this.alpnInput, '逗号分隔，只作为诊断记录随结果返回。'),
				common.formRow('ECH', this.echInput, '勾选表示 ClientHello 含 ECH 扩展；TLS 路径会判定为原始直通。'),
				E('div', { 'class': 'cp-actions' }, [ diagnoseButton, resetButton ])
			]),

			resultNodes
		];
	},

	buildResult: function(result) {
		var route = result.route || {};
		var path = result.path || '—';
		var hosts = result.host_source ? (HOST_SOURCE_LABELS[result.host_source] || result.host_source) : '—';
		var enabled = result.enabled_plugins || [];
		var applied = result.applied_plugins || [];
		var alpn = result.alpn || [];

		var routeText = route.matched
			? '命中路由 ' + (route.route_id || '—') + ' → 上游 ' + (route.upstream_name || '—') + '（' + (route.upstream_id || '—') + '）'
			: '未命中路由，直连';

		var rows = [
			[ '路径', [ common.badge(PATH_LABELS[path] || path, PATH_BADGES[path] || 'warn'), ' ', E('span', { 'class': 'cp-code' }, [ path ]) ] ],
			[ '判定原因', result.reason || '—' ],
			[ '协议', result.protocol || '—' ],
			[ 'Host', result.host || '—' ],
			[ 'Host 来源', result.host_source ? [ hosts, ' ', E('span', { 'class': 'cp-code' }, [ result.host_source ]) ] : '—' ],
			[ '策略命中', result.policy_hit ? '是' : '否' ],
			[ '捕获激活', result.capture_active ? '是' : '否' ],
			[ 'ECH', result.ech ? '是' : '否' ],
			[ 'ALPN', alpn.length ? alpn.join(', ') : '—' ],
			[ 'fake 映射存在', result.mapping_found ? '是' : '否' ],
			[ '租约到期', common.formatTime(result.lease_until) ],
			[ '启用插件', enabled.length ? enabled.join('、') : '无' ],
			[ '应用插件', applied.length ? applied.join('、') : '无' ],
			[ '路由', routeText ],
			[ '路由匹配', route.matched ? '是' : '否' ],
			[ '路由 ID', route.route_id || '—' ],
			[ '上游 ID', route.upstream_id || '—' ],
			[ '上游名称', route.upstream_name || '—' ],
			[ '回退直连', route.fallback_direct ? 'true' : 'false' ]
		];

		return common.section('诊断结果', [
			common.kvTable(rows),
			E('details', {}, [
				E('summary', {}, '原始结果（全部字段）'),
				E('pre', { 'class': 'cp-pre' }, [ JSON.stringify(result, null, 2) ])
			])
		]);
	},

	readForm: function() {
		var deviceMac = this.deviceInput.value.trim();
		if (deviceMac)
			deviceMac = common.validateMAC(deviceMac);

		var form = {
			device_mac: deviceMac,
			destination_ip: this.destinationInput.value.trim(),
			port: this.portInput.value,
			sni: this.sniInput.value.trim(),
			host: this.hostInput.value.trim(),
			method: this.methodInput.value.trim(),
			alpn: this.alpnInput.value,
			ech: !!this.echInput.checked
		};

		if (!form.destination_ip)
			throw new Error('目的 IPv4 不能为空');

		var port = parseInt(String(form.port).trim(), 10);
		if (!/^\d+$/.test(String(form.port).trim()) || !(port >= 1 && port <= 65535))
			throw new Error('目的端口必须是 1–65535 的整数');

		if (!form.method)
			form.method = 'GET';

		var alpn = form.alpn.split(',').map(function(item) { return item.trim(); }).filter(function(item) { return item.length > 0; });

		this.form = form;

		return {
			device_mac: form.device_mac,
			destination_ip: form.destination_ip,
			port: port,
			sni: form.sni,
			host: form.host,
			method: form.method,
			alpn: alpn,
			ech: form.ech
		};
	},

	diagnose: function() {
		var self = this;
		var params = this.readForm();
		return common.call('diagnose', params).then(function(result) {
			self.result = result;
			self.draw();
		}, function(err) {
			common.notifyError(err);
		});
	}
});
