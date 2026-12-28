'use strict';
'require view';
'require ui';
'require dom';
'require view.capture-proxy.common as common';

function findDevice(config, mac) {
	var devices = (config && config.devices) || [];
	for (var i = 0; i < devices.length; i++) {
		if (devices[i].mac === mac)
			return devices[i];
	}
	return null;
}

function runtimeFor(status, mac) {
	var devices = (status && status.devices) || [];
	for (var i = 0; i < devices.length; i++) {
		if (devices[i].mac === mac)
			return devices[i];
	}
	return null;
}

function pluginName(status, id) {
	var plugins = (status && status.plugins) || [];
	for (var i = 0; i < plugins.length; i++) {
		if (plugins[i].id === id)
			return plugins[i].name || id;
	}
	return id;
}

return view.extend({
	load: function() {
		return this.fetch().then(function(data) {
			return data;
		}).catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetch: function() {
		return Promise.all([
			common.call('status', {}),
			common.getConfig(),
			common.call('list_clients', {})
		]).then(function(res) {
			return {
				status: res[0],
				config: res[1].config,
				revision: res[1].revision,
				clients: (res[2] && res[2].clients) || []
			};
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
				E('h2', {}, '设备'),
				E('p', { 'class': 'cp-warn' }, [ '读取配置失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}

		this.store = data;
		this.editor = null;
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
		var devices = config.devices || [];

		var nodes = [
			E('h2', {}, '设备'),
			E('p', {}, '按 MAC 选择需要透明捕获的 LAN 设备；每台设备有独立的本地代理端口与 DNS 端口。设备级格式与策略以服务端校验为准。')
		];

		if (!status.capture_enabled)
			nodes.push(E('p', { 'class': 'cp-warn' }, '全局捕获已关闭，所有设备都不会进行新的捕获，也不会拒绝 QUIC。'));

		var addButton = common.button('添加设备', { 'class': 'cbi-button-add' }, function() {
			self.openEditor(null);
		});
		var refreshButton = common.button('刷新', {}, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});

		nodes.push(E('div', { 'class': 'cp-actions' }, [ addButton, refreshButton ]));

		if (this.editor)
			nodes.push(this.buildEditor());

		nodes.push(devices.length
			? this.buildTable()
			: E('p', { 'class': 'cp-muted' }, '尚未配置设备。点击“添加设备”从 DHCP 租约/ARP 邻居中选择 MAC。'));

		return nodes;
	},

	openEditor: function(mac) {
		if (mac && !findDevice(this.store.config, mac))
			return;
		this.editor = { mac: mac };
		this.draw();
	},

	buildEditor: function() {
		var self = this;
		var editor = this.editor;
		var isEdit = !!editor.mac;
		var device = isEdit ? findDevice(this.store.config, editor.mac) : null;
		var clients = this.store.clients || [];
		var status = this.store.status || {};

		if (isEdit && !device) {
			return E('div', { 'class': 'cp-inline' }, [
				E('h3', {}, '编辑设备'),
				E('p', { 'class': 'cp-warn' }, '设备已不存在，可能已被其他操作删除。'),
				common.button('取消', {}, function() {
					self.editor = null;
					self.draw();
				})
			]);
		}

		var nameInput = common.input(device ? device.name : '');
		var macInput = common.input(device ? device.mac : '', isEdit ? { disabled: 'disabled' } : {});
		var enabledInput = common.checkbox(device ? device.enabled : true);
		var ipsanInput = common.checkbox(device ? device.ip_san : false);
		var policiesInput = common.textarea(device ? common.textLines(device.policies || []) : '', { 'rows': 5 });

		var pluginsEditor = common.pluginsEditor(status.plugins || [], device ? (device.plugins || []) : []);

		var clientSelect = null;
		if (!isEdit) {
			var options = [ { value: '', label: '从 DHCP 租约/ARP 邻居选择 MAC（可选）' } ];
			clients.forEach(function(client) {
				var sources = (client.sources || []).join('/');
				var label = client.mac +
					(client.ip ? ' · ' + client.ip : '') +
					(client.hostname ? ' · ' + client.hostname : '') +
					(sources ? '（' + sources + '）' : '') +
					(client.configured ? ' [已配置]' : '');
				options.push({ value: client.mac, label: label, disabled: !!client.configured });
			});
			clientSelect = common.select(options, '');
			clientSelect.addEventListener('change', function() {
				var mac = clientSelect.value;
				if (!mac)
					return;
				macInput.value = mac;
				if (!nameInput.value.trim()) {
					for (var i = 0; i < clients.length; i++) {
						if (clients[i].mac === mac && clients[i].hostname) {
							nameInput.value = clients[i].hostname;
							break;
						}
					}
				}
			});
		}

		editor.nameInput = nameInput;
		editor.macInput = macInput;
		editor.enabledInput = enabledInput;
		editor.ipsanInput = ipsanInput;
		editor.policiesInput = policiesInput;
		editor.pluginsEditor = pluginsEditor;

		var rows = [];
		if (!isEdit) {
			rows.push(common.formRow('LAN 客户端', clientSelect, '来自 DHCP 租约与 ARP 邻居表；已配置的设备不可重复选择。'));
		}
		rows.push(common.formRow('MAC 地址', macInput, isEdit
			? 'MAC 不可修改；如需更换请删除后重新添加。'
			: '支持 02:00:00:00:00:01、02-00-00-00-00-01、0200.0000.0001；由服务端规范化。'));
		if (isEdit) {
			rows.push(common.formRow('槽位', E('span', { 'class': 'cp-code' }, [ String(device.slot) ]), '槽位由服务端分配，不在设备页编辑。'));
		} else {
			rows.push(common.formRow('槽位', E('span', { 'class': 'cp-code' }, '自动'), '新设备提交时 slot 置 0，由服务端 AssignDeviceSlots 分配。'));
		}
		rows.push(common.formRow('名称', nameInput));
		rows.push(common.formRow('启用', enabledInput, '设备级开关受全局总开关约束。'));
		rows.push(common.formRow('IP-SAN', ipsanInput, '无 SNI 的 TLS 连接会先由本地 CA 终结才能得知 Host，存在隐私边界；仅对明确信任的设备开启。'));
		rows.push(common.formRow('策略域名', policiesInput, '每行一个模式，保持顺序：精确 example.com、通配 *.example.com、后缀 .example.com。'));
		rows.push(common.formRow('插件覆盖', pluginsEditor.node, '启用状态为三态（继承/启用/禁用）；未编译插件不可启用；参数为 JSON 文本。'));

		var saveButton = common.button('保存并应用', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.saveEditor(); });
		});
		var cancelButton = common.button('取消', {}, function() {
			self.editor = null;
			self.draw();
		});

		rows.push(E('div', { 'class': 'cp-actions' }, [ saveButton, cancelButton ]));

		return E('div', { 'class': 'cp-inline' }, [ E('h3', {}, isEdit ? '编辑设备' : '添加设备') ].concat(rows));
	},

	saveEditor: function() {
		var self = this;
		var editor = this.editor;
		if (!editor)
			return Promise.resolve();

		var isEdit = !!editor.mac;
		var device = isEdit ? findDevice(this.store.config, editor.mac) : null;
		if (isEdit && !device) {
			this.editor = null;
			this.draw();
			throw new Error('设备已不存在，已重新加载设备列表');
		}

		var mac = isEdit ? device.mac : common.validateMAC(editor.macInput.value);
		var values = {
			name: editor.nameInput.value.trim(),
			enabled: !!editor.enabledInput.checked,
			ip_san: !!editor.ipsanInput.checked,
			policies: common.parseLines(editor.policiesInput.value),
			plugins: editor.pluginsEditor.read()
		};

		var candidate = common.clone(this.store.config);
		candidate.devices = candidate.devices || [];

		if (isEdit) {
			var target = null;
			for (var i = 0; i < candidate.devices.length; i++) {
				if (candidate.devices[i].mac === editor.mac) {
					target = candidate.devices[i];
					break;
				}
			}
			if (!target)
				throw new Error('设备已不存在');
			target.name = values.name;
			target.enabled = values.enabled;
			target.ip_san = values.ip_san;
			target.policies = values.policies;
			target.plugins = values.plugins;
		} else {
			for (var j = 0; j < candidate.devices.length; j++) {
				if (candidate.devices[j].mac === mac)
					throw new Error('该 MAC 已在设备列表中');
			}
			candidate.devices.push({
				name: values.name,
				mac: mac,
				slot: 0,
				enabled: values.enabled,
				ip_san: values.ip_san,
				policies: values.policies,
				plugins: values.plugins
			});
		}

		return common.saveConfig(this.store, candidate, {
			successMessage: isEdit ? '设备已更新并应用' : '设备已添加并应用',
			onApplied: function() {
				self.editor = null;
				return self.refresh();
			},
			onConflictReload: function() { return self.refresh(); }
		});
	},

	deleteDevice: function(mac) {
		var self = this;
		var device = findDevice(this.store.config, mac);
		var label = device ? (device.name || device.mac) : mac;
		var routeCount = (this.store.config.routes || []).filter(function(route) {
			return route.device_mac === mac;
		}).length;
		var message = '确定删除设备 ' + label + '（' + mac + '）？';
		if (routeCount)
			message += '将同时删除 ' + routeCount + ' 条设备作用域路由。';

		return common.confirm('删除设备', message, '删除', true).then(function(ok) {
			if (!ok)
				return;

			var candidate = common.clone(self.store.config);
			candidate.devices = (candidate.devices || []).filter(function(item) {
				return item.mac !== mac;
			});
			if (routeCount) {
				candidate.routes = (candidate.routes || []).filter(function(route) {
					return route.device_mac !== mac;
				});
			}

			return common.saveConfig(self.store, candidate, {
				successMessage: '设备已删除',
				onApplied: function() {
					if (self.editor && self.editor.mac === mac)
						self.editor = null;
					return self.refresh();
				},
				onConflictReload: function() { return self.refresh(); }
			});
		});
	},

	buildTable: function() {
		var self = this;
		var status = this.store.status || {};
		var devices = this.store.config.devices || [];
		var rows = devices.map(function(device) {
			var runtime = runtimeFor(status, device.mac) || {};
			var plugins = runtime.plugins || [];
			var pluginText = plugins.length ? plugins.map(function(id) { return pluginName(status, id); }).join('、') : '—';
			var policies = device.policies || [];

			var editButton = common.button('编辑', {}, function() {
				self.openEditor(device.mac);
			});
			var deleteButton = common.button('删除', { 'class': 'cbi-button-negative' }, function(ev) {
				common.press(ev.currentTarget, function() { return self.deleteDevice(device.mac); });
			});

			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [
					E('div', {}, [ device.name || '（未命名）' ]),
					E('div', { 'class': 'cp-muted cp-code' }, [ device.mac ])
				]),
				E('td', { 'class': 'td' }, [ String(device.slot == null ? '—' : device.slot) ]),
				E('td', { 'class': 'td' }, [
					device.enabled ? common.badge('启用', 'ok') : common.badge('停用', 'warn'),
					' ',
					runtime.capture_active ? common.badge('捕获中', 'ok') : common.badge('未捕获', 'warn')
				]),
				E('td', { 'class': 'td' }, [ policies.length ? policies.join('、') : '—' ]),
				E('td', { 'class': 'td cp-nowrap' },
					[ (runtime.proxy_port == null ? '代理 —' : '代理 ' + runtime.proxy_port) + ' / ' +
					(runtime.dns_port == null ? 'DNS —' : 'DNS ' + runtime.dns_port) ]),
				E('td', { 'class': 'td' }, [ runtime.has_lease ? '租约 ' + (runtime.lease_count || 0) : '无租约' ]),
				E('td', { 'class': 'td' }, [ pluginText ]),
				E('td', { 'class': 'td' }, [ editButton, ' ', deleteButton ])
			]);
		});

		var header = E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th' }, '设备'),
			E('th', { 'class': 'th' }, '槽位'),
			E('th', { 'class': 'th' }, '状态'),
			E('th', { 'class': 'th' }, '策略域名'),
			E('th', { 'class': 'th' }, '代理 / DNS 端口'),
			E('th', { 'class': 'th' }, '租约'),
			E('th', { 'class': 'th' }, '已启用插件'),
			E('th', { 'class': 'th' }, '操作')
		]);

		return E('div', { 'class': 'cp-table-scroll' }, [
			E('table', { 'class': 'table' }, [ header ].concat(rows))
		]);
	}
});
