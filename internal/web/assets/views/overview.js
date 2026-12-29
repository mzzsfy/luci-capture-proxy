'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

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

	return E('div', { 'class': 'cp-table-scroll' }, [
		E('table', { 'class': 'table' }, [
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
		})))
	]);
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

CP.views.define('overview', {
	load: function() {
		return this.fetch().catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetch: function() {
		return common.call('status', {}).then(function(status) {
			return { status: status };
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
		const web = status.web || {};
		var nft = status.nft || {};
		var ca = status.ca || {};
		var metrics = status.metrics || {};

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
		var scanCa = common.button('扫码下载 CA 根证书', {}, function(ev) {
			common.press(ev.currentTarget, function() {
				return common.openCertificateQR(ev.currentTarget);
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
					[ '代理与 DNS 监听地址', status.listen_address || '—' ],
					[ 'Web 实际监听', (web.bound_listen || '—') + (web.restart_required ? '（已修改配置，重启 manager 后生效）' : '') ],
					[ 'LAN 接口', status.lan_interface || '—' ],
					[ '数据面捕获状态', status.capture_enabled ? common.badge('已开启', 'ok') : common.badge('已关闭', 'warn') ]
				])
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
				E('div', { 'class': 'cp-actions' }, [ downloadCa, scanCa ]),
				E('p', { 'class': 'cp-muted' }, '手机可扫描短时有效、仅用于下载根证书的二维码。客户端必须信任该 CA；iOS 需要手动完全信任。')
			]),

			common.section('指标摘要', [
				metricsTable(metrics)
			])
		];
	}
});
})(window.CaptureProxy);
