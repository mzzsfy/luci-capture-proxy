'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

function overrideSummary(config, pluginId) {
	var parts = [];
	var devices = (config && config.devices) || [];
	devices.forEach(function(device) {
		(device.plugins || []).forEach(function(override) {
			if (override.id !== pluginId)
				return;
			var state = override.enabled === true ? '启用' : (override.enabled === false ? '禁用' : '继承');
			var text = (device.name || device.mac) + '：' + state;
			if (override.params !== undefined && override.params !== null)
				text += '（含参数）';
			parts.push(text);
		});
	});
	return parts.length ? parts.join('；') : '—';
}

function captureState(device) {
	if (device.capture_active)
		return { label: '捕获中', type: 'ok' };
	if (!device.enabled)
		return { label: '停用', type: 'warn' };
	return { label: '未捕获', type: 'warn' };
}

CP.views.define('plugins', {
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
				E('h2', {}, '插件'),
				E('p', { 'class': 'cp-warn' }, [ '读取插件状态失败：' + data.error.message ]),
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
		var status = this.store.status || {};
		var config = this.store.config || {};
		var plugins = status.plugins || [];
		var protocolPlugins = status.protocol_plugins || [];
		var tags = status.build_tags || [];

		var refreshButton = common.button('刷新', {}, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});

		var nodes = [
			E('h2', {}, '插件'),
			E('p', {}, '插件在构建时由 Go build tag 编入 manager 二进制，没有运行时加载、脚本插件或 JS 插件。未编译进当前二进制的插件不可用，也不能在设备上启用。'),
			E('p', {}, [ '当前构建标签：' + (tags.length ? tags.join(', ') : '（无）') + '。TLS 修复插件按设备启用/关闭与配置参数，设备页可覆盖启用状态；全局默认在设置页编辑。' ]),
			E('p', {}, '协议内容插件由 build tag 编入后自动对所有命中策略的流量生效，没有设备级开关，也不会出现在设备启用的插件列表中。'),
			E('div', { 'class': 'cp-actions' }, [ refreshButton ])
		];

		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, 'eMudhra 安全基线说明'),
			E('p', {}, 'eMudhra 过渡插件是选中设备的默认安全基线：使用版本化数据文件匹配被平台封禁的中间 CA SPKI 与被移除的根，命中即拒绝，避免代理在客户端已不信任这些 CA 后重新充当信任绕过。'),
			E('p', {}, '按设备显式关闭该基线前必须确认风险；关闭后不再执行平台封禁匹配，退回 Go 信任库校验，概览页会持续显示风险。域名级兼容模式优先要求 leaf SPKI pin；没有 pin 的兼容必须显式标记 unsafe 并显示警告。'),
			E('p', { 'class': 'cp-warn' }, '数据范围提示：随包的移除根列表不是 Microsoft 公告全部移除根的完整清单，只覆盖能核验 PEM 且位于 Mozilla/OpenWrt 信任路径中的根，也不含 AAA Certificate Services 交叉根；个别根按 Microsoft 移除公告整根封禁，可能比其他平台更严格。数据随包固定版本，运行时不会联网更新。'),
			E('p', { 'class': 'cp-muted' }, '插件清单与可用性来自 status.plugins；前端不维护固定插件 ID 清单。')
		]));

		if (!plugins.length) {
			nodes.push(E('p', { 'class': 'cp-muted' }, '状态接口未返回 TLS 修复插件信息。'));
		} else {
			var header = E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, '名称 / ID'),
				E('th', { 'class': 'th' }, '版本'),
				E('th', { 'class': 'th' }, '可用性'),
				E('th', { 'class': 'th' }, '构建标签'),
				E('th', { 'class': 'th' }, '数据版本 / 来源'),
				E('th', { 'class': 'th' }, '默认启用'),
				E('th', { 'class': 'th' }, '命中 / 失败'),
				E('th', { 'class': 'th' }, '设备覆盖'),
				E('th', { 'class': 'th' }, '描述')
			]);

			var rows = plugins.map(function(plugin) {
				var availability = [];
				if (plugin.available) {
					availability.push(common.badge('已编译', 'ok'));
				} else {
					availability.push(common.badge('不可用', 'error'));
					availability.push(E('div', { 'class': 'cp-warn' }, [ plugin.reason || '当前二进制未编译该插件' ]));
				}

				var dataCell = [
					E('div', {}, [ '版本：' + (plugin.data_version || '—') ]),
					E('div', {}, [ '来源：' + (plugin.data_source || '—') ]),
					E('div', { 'class': 'cp-muted' }, [ '数据文件：' + (plugin.data_file || '—') ])
				];

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('div', {}, [ plugin.name || plugin.id || '—' ]),
						E('div', { 'class': 'cp-muted cp-code' }, [ plugin.id || '' ])
					]),
					E('td', { 'class': 'td' }, [ plugin.version || '—' ]),
					E('td', { 'class': 'td' }, availability),
					E('td', { 'class': 'td cp-code' }, [ plugin.build_tag || '—' ]),
					E('td', { 'class': 'td' }, dataCell),
					E('td', { 'class': 'td' }, [ plugin.default_enabled ? '是' : '否' ]),
					E('td', { 'class': 'td cp-nowrap' }, [ String(plugin.hits == null ? 0 : plugin.hits) + ' / ' + String(plugin.failures == null ? 0 : plugin.failures) ]),
					E('td', { 'class': 'td' }, [ overrideSummary(config, plugin.id) ]),
					E('td', { 'class': 'td' }, [ plugin.description || '—' ])
				]);
			});

			nodes.push(common.section('TLS 修复插件', [
				E('div', { 'class': 'cp-table-scroll' }, [
					E('table', { 'class': 'table' }, [ header ].concat(rows))
				]),
				E('p', { 'class': 'cp-muted' }, '命中/失败为运行时计数；默认启用为当前全局默认（每设备还可覆盖）。')
			]));
		}

		var protocolNodes = [];
		if (!protocolPlugins.length) {
			protocolNodes.push(E('p', { 'class': 'cp-muted' }, '状态接口未返回协议内容插件信息。'));
		} else {
			var protocolHeader = E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, '名称 / ID'),
				E('th', { 'class': 'th' }, '版本'),
				E('th', { 'class': 'th' }, '可用性'),
				E('th', { 'class': 'th' }, '构建标签'),
				E('th', { 'class': 'th' }, '描述')
			]);
			var protocolRows = protocolPlugins.map(function(plugin) {
				var availability = [];
				if (plugin.available) {
					availability.push(common.badge('已编译', 'ok'));
				} else {
					availability.push(common.badge('不可用', 'error'));
					availability.push(E('div', { 'class': 'cp-warn' }, [ plugin.reason || '当前二进制未编译该插件' ]));
				}
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('div', {}, [ plugin.name || plugin.id || '—' ]),
						E('div', { 'class': 'cp-muted cp-code' }, [ plugin.id || '' ])
					]),
					E('td', { 'class': 'td' }, [ plugin.version || '—' ]),
					E('td', { 'class': 'td' }, availability),
					E('td', { 'class': 'td cp-code' }, [ plugin.build_tag || '—' ]),
					E('td', { 'class': 'td' }, [ plugin.description || '—' ])
				]);
			});
			protocolNodes.push(E('div', { 'class': 'cp-table-scroll' }, [
				E('table', { 'class': 'table' }, [ protocolHeader ].concat(protocolRows))
			]));
			protocolNodes.push(E('p', { 'class': 'cp-muted' }, '协议内容插件由构建标签决定可用性，编入后自动生效；运行时没有启停、参数或设备覆盖。'));
		}
		nodes.push(common.section('协议内容插件', protocolNodes));

		var devices = status.devices || [];
		var deviceRows = devices.map(function(device) {
			var enabled = device.plugins || [];
			var capture = captureState(device);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [
					E('div', {}, [ device.name || '（未命名）' ]),
					E('div', { 'class': 'cp-muted cp-code' }, [ device.mac || '—' ])
				]),
				E('td', { 'class': 'td' }, [
					common.badge(capture.label, capture.type),
					E('div', { 'class': 'cp-muted' }, [ '配置启用：' + (device.enabled ? '是' : '否') ])
				]),
				E('td', { 'class': 'td' }, [ device.ip_san ? '开启' : '关闭' ]),
				E('td', { 'class': 'td' }, [ enabled.length ? enabled.join('、') : '无' ])
			]);
		});

		nodes.push(common.section('设备运行时启用的插件', [
			devices.length
				? E('div', { 'class': 'cp-table-scroll' }, [
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr' }, [
							E('th', { 'class': 'th' }, '设备'),
							E('th', { 'class': 'th' }, '捕获状态'),
							E('th', { 'class': 'th' }, 'IP-SAN'),
							E('th', { 'class': 'th' }, '已启用插件')
						])
					].concat(deviceRows))
				])
				: E('p', { 'class': 'cp-muted' }, '尚未配置设备。')
		]));

		return nodes;
	}
});
})(window.CaptureProxy);
