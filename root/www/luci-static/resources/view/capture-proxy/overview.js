'use strict';
'require view';
'require ui';
'require dom';
'require view.capture-proxy.common as common';

var METRIC_LABELS = {
	mitm: 'MITM 捕获次数',
	passthrough: '原始直通次数',
	h2: 'HTTP/2 次数',
	ip_san: 'IP-SAN 捕获次数',
	fake: 'fake 路径次数',
	sni: 'SNI 路径次数',
	host: 'Host 路径次数',
	ech: 'ECH 直通次数',
	websocket: 'WebSocket 次数',
	quic_rejected: 'QUIC 拒绝次数',
	upstream_failure: '上游失败次数',
	config_failure: '配置失败次数',
	nft_failure: 'nft 失败次数'
};

function metricsTable(metrics) {
	var keys = Object.keys(METRIC_LABELS).filter(function(key) {
		return Object.prototype.hasOwnProperty.call(metrics, key);
	});
	Object.keys(metrics).sort().forEach(function(key) {
		if (!Object.prototype.hasOwnProperty.call(METRIC_LABELS, key))
			keys.push(key);
	});

	if (!keys.length)
		return E('p', { 'class': 'cp-muted' }, '暂无计数。');

	return E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th' }, '指标'),
			E('th', { 'class': 'th' }, '说明'),
			E('th', { 'class': 'th' }, '值')
		])
	].concat(keys.map(function(key) {
		var label = METRIC_LABELS[key] || '其他计数';
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [ E('span', { 'class': 'cp-code' }, [ key ]) ]),
			E('td', { 'class': 'td' }, [ label ]),
			E('td', { 'class': 'td' }, [ String(metrics[key] == null ? 0 : metrics[key]) ])
		]);
	})));
}

function connectionsText(connections) {
	if (!connections || !connections.total)
		return '当前无活动连接。';

	var rows = [ '总计：' + connections.total ];
	var perDevice = connections.per_device || {};
	Object.keys(perDevice).sort().forEach(function(mac) {
		rows.push(mac + '：' + perDevice[mac]);
	});
	return rows.join('；');
}

return view.extend({
	load: function() {
		return Promise.all([ common.call('status', {}), common.getConfig() ]).then(function(res) {
			return { status: res[0], config: res[1].config, revision: res[1].revision };
		}).catch(function(err) {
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
		common.ensureStyle();
		this.root = E('div', { 'class': 'capture-proxy-page' });

		if (data.error) {
			dom.content(this.root, [
				E('h2', {}, '抓包代理'),
				E('p', { 'class': 'cp-warn' }, [ '读取运行状态失败：' + data.error.message ]),
				common.button('重试', {}, function() { window.location.reload(); })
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
		var status = this.store.status || {};
		var config = this.store.config || {};
		var nft = status.nft || {};
		var ca = status.ca || {};
		var metrics = status.metrics || {};

		var captureInput = common.checkbox(config.capture_enabled);
		var applyCapture = common.button('应用全局捕获开关', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() {
				var candidate = common.clone(self.store.config);
				candidate.capture_enabled = !!captureInput.checked;
				return common.saveConfig(self.store, candidate, {
					successMessage: '全局捕获开关已应用',
					onApplied: function() { return self.refresh(); },
					onConflictReload: function() { return self.refresh(); }
				});
			});
		});

		var refreshButton = common.button('刷新状态', {}, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});

		var risks = status.risks || [];
		var riskNodes = risks.length ? risks.map(function(risk) {
			var detail = risk.message || '';
			if (risk.device_mac)
				detail += '（设备 ' + risk.device_mac + '）';
			if (risk.pattern)
				detail += '（域名模式 ' + risk.pattern + '）';
			return E('li', {}, [
				common.badge(risk.level === 'warning' ? '警告' : (risk.level || '风险'), 'warn'),
				' ',
				E('span', { 'class': 'cp-code' }, [ risk.code || '' ]),
				'：',
				detail
			]);
		}) : [ E('p', { 'class': 'cp-muted' }, '当前无风险提示。') ];

		var downloadCa = common.button('下载 CA 根证书', {}, function(ev) {
			common.press(ev.currentTarget, function() {
				return common.call('ca_cert', {}).then(function(result) {
					if (!result || !result.pem)
						throw new Error('ca_cert 未返回 PEM');
					common.downloadText('capture-proxy-ca.pem', result.pem, 'application/x-pem-file');
					common.notify('info', 'CA 根证书下载已开始，请通过受信任渠道分发给客户端。');
				});
			});
		});

		return [
			E('h2', {}, '抓包代理'),
			E('div', { 'class': 'cp-actions' }, [ refreshButton ]),

			common.section('运行信息', [
				common.kvTable([
					[ '版本', status.version || '—' ],
					[ '配置修订', String(status.revision == null ? '—' : status.revision) ],
					[ '构建标签', (status.build_tags && status.build_tags.length) ? status.build_tags.join(', ') : '（无）' ],
					[ '管理监听', status.listen_address || '—' ],
					[ 'LAN 接口', status.lan_interface || '—' ],
					[ '数据面捕获状态', status.capture_enabled ? common.badge('已开启', 'ok') : common.badge('已关闭', 'warn') ]
				])
			]),

			common.section('全局捕获开关', [
				E('div', { 'class': 'cp-actions' }, [
					E('label', {}, [ captureInput, ' 启用全局捕获' ]),
					applyCapture
				]),
				E('p', { 'class': 'cp-muted' }, '全局开关是总开关；关闭时所有设备停止捕获并停止拒绝 QUIC，已缓存的 fake 租约按设计直通至到期。')
			]),

			common.section('风险提示', [
				E('ul', {}, riskNodes)
			]),

			common.section('nft 状态', [
				common.kvTable([
					[ '表', nft.table || '—' ],
					[ '规则状态', nft.applied ? common.badge('已应用', 'ok') : common.badge('未应用', 'error') ],
					[ '规则数', String(nft.rules == null ? '—' : nft.rules) ],
					[ '活跃设备数', String(nft.active_devices == null ? '—' : nft.active_devices) ],
					[ '租约设备数', String(nft.lease_devices == null ? '—' : nft.lease_devices) ],
					[ '捕获端口数', String(nft.capture_port_count == null ? '—' : nft.capture_port_count) ],
					[ 'QUIC 拒绝计数', String(nft.quic_rejected == null ? '—' : nft.quic_rejected) ],
					[ 'QUIC 统计错误', nft.quic_rejected_error || '—' ],
					[ '最近错误', nft.last_error || '—' ],
					[ '最近尝试', common.formatTime(nft.last_attempt_at) ],
					[ '最近成功', common.formatTime(nft.last_success_at) ]
				])
			]),

			common.section('监听器、连接与映射', [
				common.kvTable([
					[ '监听器数量', String(status.listeners == null ? '—' : status.listeners) ],
					[ '活动连接', connectionsText(status.connections) ],
					[ 'fake 映射数', String(status.mapping_count == null ? '—' : status.mapping_count) ],
					[ '存在租约的设备数', String(status.lease_count == null ? '—' : status.lease_count) ],
					[ '设备数', String((status.devices || []).length) ]
				])
			]),

			common.section('CA 根证书', [
				common.kvTable([
					[ 'SHA-256 指纹', E('span', { 'class': 'cp-code' }, [ ca.fingerprint_sha256 || '—' ]) ],
					[ '主体', ca.subject || '—' ],
					[ '生效时间', common.formatTime(ca.not_before) ],
					[ '失效时间', common.formatTime(ca.not_after) ]
				]),
				E('div', { 'class': 'cp-actions' }, [ downloadCa ]),
				E('p', { 'class': 'cp-muted' }, '根证书只能经认证后的 LuCI/rpcd 下载；客户端必须信任该 CA，iOS 需要手动完全信任。')
			]),

			common.section('指标摘要', [
				metricsTable(metrics)
			])
		];
	}
});
