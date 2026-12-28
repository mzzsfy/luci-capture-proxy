'use strict';
'require view';
'require ui';
'require dom';
'require view.capture-proxy.common as common';

var ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function findUpstream(config, id) {
	var list = (config && config.upstreams) || [];
	for (var i = 0; i < list.length; i++) {
		if (list[i].id === id)
			return list[i];
	}
	return null;
}

function findRoute(config, id) {
	var list = (config && config.routes) || [];
	for (var i = 0; i < list.length; i++) {
		if (list[i].id === id)
			return list[i];
	}
	return null;
}

function deviceLabel(config, mac) {
	var devices = (config && config.devices) || [];
	for (var i = 0; i < devices.length; i++) {
		if (devices[i].mac === mac)
			return devices[i].name ? devices[i].name + '（' + mac + '）' : mac;
	}
	return mac || '—';
}

function intValue(input, label) {
	var text = String(input.value === undefined || input.value === null ? '' : input.value).trim();
	if (!/^-?\d+$/.test(text))
		throw new Error(label + ' 必须是整数');
	var value = parseInt(text, 10);
	if (!isFinite(value))
		throw new Error(label + ' 非法');
	return value;
}

function throwIf(condition, message) {
	if (condition)
		throw new Error(message);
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
				E('h2', {}, '上游代理与路由'),
				E('p', { 'class': 'cp-warn' }, [ '读取配置失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}

		this.store = data;
		this.upstreamEditor = null;
		this.routeEditor = null;
		this.testPanel = null;
		this.draw();
		return this.root;
	},

	draw: function() {
		dom.content(this.root, this.build());
	},

	build: function() {
		var self = this;
		var refreshButton = common.button('刷新', {}, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});

		return [
			E('h2', {}, '上游代理与路由'),
			E('p', {}, '上游代理凭据只写不读：get_config 返回空密码与 password_set；不修改密码时提交会保持 password_set=true，由服务端沿用旧密码。'),
			E('div', { 'class': 'cp-actions' }, [ refreshButton ]),
			this.buildUpstreamSection(),
			this.buildRouteSection(),
			this.buildDefaultsSection()
		];
	},

	buildUpstreamSection: function() {
		var self = this;
		var upstreams = this.store.config.upstreams || [];

		var addButton = common.button('添加上游代理', { 'class': 'cbi-button-add' }, function() {
			self.upstreamEditor = { id: null };
			self.draw();
		});

		var nodes = [ E('div', { 'class': 'cp-actions' }, [ addButton ]) ];

		if (this.upstreamEditor)
			nodes.push(this.buildUpstreamEditor());

		if (!upstreams.length) {
			nodes.push(E('p', { 'class': 'cp-muted' }, '尚未配置上游代理。'));
			return common.section('上游代理', nodes);
		}

		var header = E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th' }, 'ID / 名称'),
			E('th', { 'class': 'th' }, '方案'),
			E('th', { 'class': 'th' }, '地址'),
			E('th', { 'class': 'th' }, '认证'),
			E('th', { 'class': 'th' }, 'TLS'),
			E('th', { 'class': 'th' }, '拨号超时'),
			E('th', { 'class': 'th' }, '操作')
		]);

		var rows = upstreams.map(function(upstream) {
			var tls = upstream.tls || {};
			var auth = upstream.username ? upstream.username : '';
			if (upstream.password_set)
				auth = auth ? auth + '（已设置密码）' : '已设置密码';
			if (!auth)
				auth = '无';
			var tlsText = upstream.scheme === 'https'
				? (tls.ca ? '自定义 CA' : '系统 CA') + (tls.server_name ? '，SNI ' + tls.server_name : '')
				: '—';

			var editButton = common.button('编辑', {}, function() {
				self.upstreamEditor = { id: upstream.id };
				self.draw();
			});
			var testButton = common.button('测试', {}, function() {
				self.testPanel = { upstreamId: upstream.id, host: 'example.com', port: 443, result: null, error: null };
				self.draw();
			});
			var deleteButton = common.button('删除', { 'class': 'cbi-button-negative' }, function(ev) {
				common.press(ev.currentTarget, function() { return self.deleteUpstream(upstream.id); });
			});

			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [
					E('div', {}, [ upstream.name || '（未命名）' ]),
					E('div', { 'class': 'cp-muted cp-code' }, [ upstream.id ])
				]),
				E('td', { 'class': 'td' }, [ upstream.scheme || '—' ]),
				E('td', { 'class': 'td' }, [ (upstream.host || '—') + ':' + (upstream.port == null ? '—' : upstream.port) ]),
				E('td', { 'class': 'td' }, [ auth ]),
				E('td', { 'class': 'td' }, [ tlsText ]),
				E('td', { 'class': 'td cp-nowrap' }, [ upstream.dial_timeout || '0s' ]),
				E('td', { 'class': 'td' }, [ editButton, ' ', testButton, ' ', deleteButton ])
			]);
		});

		nodes.push(E('div', { 'class': 'cp-table-scroll' }, [
			E('table', { 'class': 'table' }, [ header ].concat(rows))
		]));

		if (this.testPanel)
			nodes.push(this.buildTestPanel());

		return common.section('上游代理', nodes);
	},

	buildUpstreamEditor: function() {
		var self = this;
		var editor = this.upstreamEditor;
		var isEdit = !!editor.id;
		var upstream = isEdit ? findUpstream(this.store.config, editor.id) : null;

		if (isEdit && !upstream) {
			return E('div', { 'class': 'cp-inline' }, [
				E('h3', {}, '编辑上游代理'),
				E('p', { 'class': 'cp-warn' }, '上游代理已不存在，可能已被其他操作删除。'),
				common.button('取消', {}, function() {
					self.upstreamEditor = null;
					self.draw();
				})
			]);
		}

		var tls = (upstream && upstream.tls) || {};
		var idInput = common.input(upstream ? upstream.id : '', isEdit ? { disabled: 'disabled' } : { placeholder: '例如 proxy-a' });
		var nameInput = common.input(upstream ? upstream.name : '');
		var schemeSelect = common.select([
			{ value: 'http', label: 'http' },
			{ value: 'https', label: 'https' },
			{ value: 'socks5', label: 'socks5' }
		], upstream ? upstream.scheme : 'http');
		var hostInput = common.input(upstream ? upstream.host : '', { placeholder: '代理主机名或 IP' });
		var portInput = common.numberInput(upstream ? upstream.port : '', { min: 1, max: 65535, placeholder: '例如 8080' });
		var usernameInput = common.input(upstream ? upstream.username : '', { placeholder: '可选' });
		var passwordInput = common.input('', {
			type: 'password',
			autocomplete: 'new-password',
			placeholder: upstream && upstream.password_set
				? '已设置密码，留空保持不变'
				: (upstream ? '未设置密码，留空保持无密码' : '可选')
		});
		var hasSavedPassword = !!(upstream && upstream.password_set);
		var clearPasswordInput = hasSavedPassword ? common.checkbox(false, {
			'click': function(ev) {
				var checked = !!ev.currentTarget.checked;
				passwordInput.disabled = checked;
				if (checked)
					passwordInput.value = '';
			}
		}) : null;
		var caInput = common.textarea(tls.ca || '', { placeholder: '自定义 CA PEM，仅 https 代理使用' }, 4);
		var serverNameInput = common.input(tls.server_name || '', { placeholder: '可选，仅 https 代理使用' });
		var timeoutInput = common.input(upstream ? upstream.dial_timeout : ((this.store.config.limits || {}).dial_timeout || '10s'), { placeholder: '例如 10s' });

		editor.idInput = idInput;
		editor.nameInput = nameInput;
		editor.schemeSelect = schemeSelect;
		editor.hostInput = hostInput;
		editor.portInput = portInput;
		editor.usernameInput = usernameInput;
		editor.passwordInput = passwordInput;
		editor.clearPasswordInput = clearPasswordInput;
		editor.caInput = caInput;
		editor.serverNameInput = serverNameInput;
		editor.timeoutInput = timeoutInput;

		var saveButton = common.button('保存并应用', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.saveUpstream(); });
		});
		var cancelButton = common.button('取消', {}, function() {
			self.upstreamEditor = null;
			self.draw();
		});

		var rows = [
			E('h3', {}, isEdit ? '编辑上游代理' : '添加上游代理'),
			common.formRow('ID', idInput, isEdit ? 'ID 被路由引用，创建后不可修改。' : '字母、数字、点、下划线、连字符，最长 64 字符。'),
			common.formRow('名称', nameInput, '名称会写入 flow 的上游字段。'),
			common.formRow('方案', schemeSelect),
			common.formRow('主机', hostInput),
			common.formRow('端口', portInput),
			common.formRow('用户名', usernameInput),
			common.formRow('密码', passwordInput, hasSavedPassword
				? '密码只写不读；留空保持原密码，输入新密码则替换。'
				: '密码只写不读；留空提交时保持原密码状态。')
		];
		if (hasSavedPassword)
			rows.push(common.formRow('清除已保存密码', clearPasswordInput, '勾选后提交空密码并清除已保存密码，此时忽略新密码输入。'));
		rows.push(
			common.formRow('TLS CA（PEM）', caInput, '仅 https 代理支持；不填使用系统信任库。'),
			common.formRow('TLS server_name', serverNameInput, '仅 https 代理支持，可覆盖代理证书校验的 SNI。'),
			common.formRow('拨号超时', timeoutInput, 'Go duration 文本，例如 10s、500ms；服务端校验。'),
			E('div', { 'class': 'cp-actions' }, [ saveButton, cancelButton ])
		);
		return E('div', { 'class': 'cp-inline' }, rows);
	},

	saveUpstream: function() {
		var self = this;
		var editor = this.upstreamEditor;
		if (!editor)
			return Promise.resolve();

		var isEdit = !!editor.id;
		var existing = isEdit ? findUpstream(this.store.config, editor.id) : null;
		throwIf(isEdit && !existing, '上游代理已不存在，已重新加载配置');

		var id = isEdit ? existing.id : String(editor.idInput.value).trim();
		var name = editor.nameInput.value.trim();
		var scheme = editor.schemeSelect.value;
		var host = editor.hostInput.value.trim();
		var port = intValue(editor.portInput, '端口');
		var username = editor.usernameInput.value;
		var ca = editor.caInput.value;
		var serverName = editor.serverNameInput.value.trim();
		var timeout = editor.timeoutInput.value.trim();
		var clearPassword = !!(editor.clearPasswordInput && editor.clearPasswordInput.checked);

		throwIf(!id, '上游 ID 不能为空');
		throwIf(!ID_PATTERN.test(id), '上游 ID 只允许字母、数字、点、下划线和连字符，且以字母或数字开头，最长 64 字符');
		throwIf(!name, '上游名称不能为空');
		throwIf([ 'http', 'https', 'socks5' ].indexOf(scheme) < 0, '上游方案非法');
		throwIf(!host, '上游主机不能为空');
		throwIf(port < 1 || port > 65535, '端口必须在 1–65535 之间');
		throwIf(!timeout, '拨号超时不能为空，例如 10s');

		var candidate = common.clone(this.store.config);
		candidate.upstreams = candidate.upstreams || [];

		var target;
		if (isEdit) {
			target = null;
			for (var i = 0; i < candidate.upstreams.length; i++) {
				if (candidate.upstreams[i].id === editor.id) {
					target = candidate.upstreams[i];
					break;
				}
			}
			throwIf(!target, '上游代理已不存在');
		} else {
			for (var j = 0; j < candidate.upstreams.length; j++)
				throwIf(candidate.upstreams[j].id === id, '上游 ID 已存在：' + id);
			target = { id: id, tls: {} };
			candidate.upstreams.push(target);
		}

		target.name = name;
		target.scheme = scheme;
		target.host = host;
		target.port = port;
		target.username = username;
		target.dial_timeout = timeout;

		if (!target.tls || typeof(target.tls) !== 'object')
			target.tls = {};
		if (scheme === 'https') {
			if (ca.trim())
				target.tls.ca = ca;
			else
				delete target.tls.ca;
			if (serverName)
				target.tls.server_name = serverName;
			else
				delete target.tls.server_name;
		} else {
			// 非 https 代理不接受 TLS 字段，切换方案时同时清理。
			delete target.tls.ca;
			delete target.tls.server_name;
		}

		common.applyUpstreamPassword(target, clearPassword ? '' : editor.passwordInput.value, clearPassword);

		return common.saveConfig(this.store, candidate, {
			successMessage: isEdit ? '上游代理已更新并应用' : '上游代理已添加并应用',
			onApplied: function() {
				self.upstreamEditor = null;
				self.routeEditor = null;
				self.testPanel = null;
				return self.refresh();
			},
			onConflictReload: function() { return self.refresh(); }
		});
	},

	deleteUpstream: function(id) {
		var self = this;
		var upstream = findUpstream(this.store.config, id);
		var label = upstream ? (upstream.name || id) : id;
		var routeCount = (this.store.config.routes || []).filter(function(route) {
			return route.upstream_id === id;
		}).length;
		var message = '确定删除上游代理 ' + label + '（' + id + '）？';
		if (routeCount)
			message += '将同时删除引用它的 ' + routeCount + ' 条路由。';

		return common.confirm('删除上游代理', message, '删除', true).then(function(ok) {
			if (!ok)
				return;
			var candidate = common.clone(self.store.config);
			candidate.upstreams = (candidate.upstreams || []).filter(function(item) {
				return item.id !== id;
			});
			if (routeCount) {
				candidate.routes = (candidate.routes || []).filter(function(route) {
					return route.upstream_id !== id;
				});
			}
			return common.saveConfig(self.store, candidate, {
				successMessage: '上游代理已删除',
				onApplied: function() {
					self.upstreamEditor = null;
					self.routeEditor = null;
					if (self.testPanel && self.testPanel.upstreamId === id)
						self.testPanel = null;
					return self.refresh();
				},
				onConflictReload: function() { return self.refresh(); }
			});
		});
	},

	buildTestPanel: function() {
		var self = this;
		var panel = this.testPanel;
		var upstream = findUpstream(this.store.config, panel.upstreamId);
		if (!upstream) {
			return E('div', { 'class': 'cp-inline' }, [
				E('h3', {}, '测试上游连接'),
				E('p', { 'class': 'cp-warn' }, '上游代理已不存在。'),
				common.button('关闭', {}, function() {
					self.testPanel = null;
					self.draw();
				})
			]);
		}

		var hostInput = common.input(panel.host, { placeholder: '目标主机，例如 example.com' });
		var portInput = common.numberInput(panel.port, { min: 1, max: 65535 });
		var resultNode;

		if (panel.result) {
			resultNode = E('p', { 'class': 'cp-badge-ok' }, [
				'成功：' + (panel.result.upstream_name || '') + '（' + (panel.result.scheme || '') + '）→ ' +
				(panel.result.target_host || '') + ':' + panel.result.target_port +
				'，耗时 ' + panel.result.latency_ms + ' ms'
			]);
		} else if (panel.error) {
			resultNode = E('p', { 'class': 'cp-warn' }, [ '失败：' + panel.error ]);
		} else {
			resultNode = E('p', { 'class': 'cp-muted' }, [ '尚未测试。测试只建立到目标的隧道，不发送应用数据。' ]);
		}

		var testButton = common.button('测试连接', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() {
				panel.host = hostInput.value.trim();
				panel.port = portInput.value;
				panel.result = null;
				panel.error = null;

				var port;
				try {
					throwIf(!panel.host, '目标主机不能为空');
					port = intValue(portInput, '目标端口');
					throwIf(port < 1 || port > 65535, '目标端口必须在 1–65535 之间');
				} catch (err) {
					panel.error = err.message;
					common.notifyError(err);
					self.draw();
					return Promise.resolve();
				}

				return common.call('test_upstream', {
					upstream_id: panel.upstreamId,
					target_host: panel.host,
					target_port: port
				}).then(function(result) {
					panel.result = result;
					panel.error = null;
					self.draw();
				}, function(err) {
					err = common.normalizeError(err);
					panel.error = err.message;
					common.notifyError(err);
					self.draw();
				});
			});
		});

		var closeButton = common.button('关闭', {}, function() {
			self.testPanel = null;
			self.draw();
		});

		return E('div', { 'class': 'cp-inline' }, [
			E('h3', {}, [ '测试上游连接：' + (upstream.name || upstream.id) + '（' + upstream.id + '）' ]),
			common.formRow('目标主机', hostInput),
			common.formRow('目标端口', portInput),
			E('div', { 'class': 'cp-actions' }, [ testButton, closeButton ]),
			resultNode
		]);
	},

	buildRouteSection: function() {
		var self = this;
		var config = this.store.config;
		var routes = config.routes || [];
		var upstreams = config.upstreams || [];

		var addButton = common.button('添加路由', { 'class': 'cbi-button-add' }, function() {
			self.routeEditor = { id: null };
			self.draw();
		});

		var nodes = [];
		if (!upstreams.length)
			nodes.push(E('p', { 'class': 'cp-warn' }, '尚无上游代理；添加路由前需要先创建上游代理。'));

		nodes.push(E('div', { 'class': 'cp-actions' }, [ addButton ]));

		if (this.routeEditor)
			nodes.push(this.buildRouteEditor());

		if (!routes.length) {
			nodes.push(E('p', { 'class': 'cp-muted' }, '尚未配置域名路由，未命中路由的流量直连。'));
			return common.section('域名路由', nodes);
		}

		var header = E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th' }, 'ID'),
			E('th', { 'class': 'th' }, '模式'),
			E('th', { 'class': 'th' }, '上游'),
			E('th', { 'class': 'th' }, '设备作用域'),
			E('th', { 'class': 'th' }, '启用'),
			E('th', { 'class': 'th' }, '回退直连'),
			E('th', { 'class': 'th' }, '优先级'),
			E('th', { 'class': 'th' }, '操作')
		]);

		var rows = routes.map(function(route) {
			var upstream = findUpstream(config, route.upstream_id);
			var upstreamText = upstream ? (upstream.name || upstream.id) + '（' + upstream.id + '）' : (route.upstream_id || '—') + '（不存在）';
			var fallbackText = route.fallback_direct === undefined
				? '继承（' + ((config.route_defaults || {}).fallback_direct ? 'true' : 'false') + '）'
				: String(route.fallback_direct);
			var priorityText = route.priority === undefined
				? '继承（' + String((config.route_defaults || {}).priority) + '）'
				: String(route.priority);

			var editButton = common.button('编辑', {}, function() {
				self.routeEditor = { id: route.id };
				self.draw();
			});
			var deleteButton = common.button('删除', { 'class': 'cbi-button-negative' }, function(ev) {
				common.press(ev.currentTarget, function() { return self.deleteRoute(route.id); });
			});

			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td cp-code' }, [ route.id || '—' ]),
				E('td', { 'class': 'td' }, [ route.pattern || '—' ]),
				E('td', { 'class': 'td' }, [ upstreamText ]),
				E('td', { 'class': 'td' }, [ route.device_mac ? deviceLabel(config, route.device_mac) : '全局' ]),
				E('td', { 'class': 'td' }, [ route.enabled ? common.badge('启用', 'ok') : common.badge('停用', 'warn') ]),
				E('td', { 'class': 'td' }, [ fallbackText ]),
				E('td', { 'class': 'td' }, [ priorityText ]),
				E('td', { 'class': 'td' }, [ editButton, ' ', deleteButton ])
			]);
		});

		nodes.push(E('div', { 'class': 'cp-table-scroll' }, [
			E('table', { 'class': 'table' }, [ header ].concat(rows))
		]));

		return common.section('域名路由', nodes);
	},

	buildRouteEditor: function() {
		var self = this;
		var config = this.store.config;
		var editor = this.routeEditor;
		var isEdit = !!editor.id;
		var route = isEdit ? findRoute(config, editor.id) : null;

		if (isEdit && !route) {
			return E('div', { 'class': 'cp-inline' }, [
				E('h3', {}, '编辑路由'),
				E('p', { 'class': 'cp-warn' }, '路由已不存在，可能已被其他操作删除。'),
				common.button('取消', {}, function() {
					self.routeEditor = null;
					self.draw();
				})
			]);
		}

		var defaults = config.route_defaults || {};
		var upstreams = config.upstreams || [];
		var devices = config.devices || [];

		var idInput = common.input(route ? route.id : '', isEdit ? { disabled: 'disabled' } : { placeholder: '例如 r-example' });
		var patternInput = common.input(route ? route.pattern : '', { placeholder: '精确、*.example.com 或 .example.com' });
		var upstreamSelect = common.select(upstreams.map(function(upstream) {
			return { value: upstream.id, label: (upstream.name || upstream.id) + '（' + upstream.id + '）' };
		}), route ? route.upstream_id : (upstreams.length ? upstreams[0].id : ''));
		var deviceSelect = common.select([ { value: '', label: '全局（所有设备）' } ].concat(devices.map(function(device) {
			return { value: device.mac, label: (device.name || '未命名') + '（' + device.mac + '）' };
		})), route ? (route.device_mac || '') : '');
		var enabledInput = common.checkbox(route ? route.enabled : true);
		var fallbackSelect = common.select([
			{ value: '', label: '继承全局默认（' + (defaults.fallback_direct ? 'true' : 'false') + '）' },
			{ value: 'true', label: 'true' },
			{ value: 'false', label: 'false' }
		], route && route.fallback_direct !== undefined ? String(route.fallback_direct) : '');
		var priorityInput = common.input(route && route.priority !== undefined ? String(route.priority) : '', {
			placeholder: '留空继承全局默认（' + String(defaults.priority) + '）'
		});

		editor.idInput = idInput;
		editor.patternInput = patternInput;
		editor.upstreamSelect = upstreamSelect;
		editor.deviceSelect = deviceSelect;
		editor.enabledInput = enabledInput;
		editor.fallbackSelect = fallbackSelect;
		editor.priorityInput = priorityInput;

		var saveButton = common.button('保存并应用', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.saveRoute(); });
		});
		var cancelButton = common.button('取消', {}, function() {
			self.routeEditor = null;
			self.draw();
		});

		return E('div', { 'class': 'cp-inline' }, [
			E('h3', {}, isEdit ? '编辑路由' : '添加路由'),
			common.formRow('ID', idInput, isEdit ? 'ID 创建后不可修改。' : '字母、数字、点、下划线、连字符，最长 64 字符。'),
			common.formRow('域名模式', patternInput, '精确 example.com、通配 *.example.com（不匹配 apex）、后缀 .example.com（匹配 apex 与子域）。'),
			common.formRow('上游代理', upstreamSelect),
			common.formRow('设备作用域', deviceSelect, '设备作用域规则整体优先于全局规则。'),
			common.formRow('启用', enabledInput),
			common.formRow('回退直连', fallbackSelect, '仅在代理/隧道建立失败且尚未向源站发送应用数据时生效。'),
			common.formRow('优先级', priorityInput, '整数；留空表示继承全局默认。同模式同作用域时数值大者优先。'),
			E('div', { 'class': 'cp-actions' }, [ saveButton, cancelButton ])
		]);
	},

	saveRoute: function() {
		var self = this;
		var editor = this.routeEditor;
		if (!editor)
			return Promise.resolve();

		var isEdit = !!editor.id;
		var existing = isEdit ? findRoute(this.store.config, editor.id) : null;
		throwIf(isEdit && !existing, '路由已不存在，已重新加载配置');

		var config = this.store.config;
		var id = isEdit ? existing.id : String(editor.idInput.value).trim();
		var pattern = editor.patternInput.value.trim();
		var upstreamId = editor.upstreamSelect.value;
		var deviceMac = editor.deviceSelect.value || '';
		var enabled = !!editor.enabledInput.checked;
		var fallbackValue = editor.fallbackSelect.value;
		var priorityText = editor.priorityInput.value.trim();

		throwIf(!id, '路由 ID 不能为空');
		throwIf(!ID_PATTERN.test(id), '路由 ID 只允许字母、数字、点、下划线和连字符，且以字母或数字开头，最长 64 字符');
		throwIf(!pattern, '域名模式不能为空');
		throwIf(!upstreamId, '请选择上游代理');
		throwIf(!findUpstream(config, upstreamId), '所选上游代理不存在');

		var priority;
		if (priorityText !== '') {
			throwIf(!/^-?\d+$/.test(priorityText), '优先级必须是整数');
			priority = parseInt(priorityText, 10);
		}

		var candidate = common.clone(config);
		candidate.routes = candidate.routes || [];

		var target;
		if (isEdit) {
			target = null;
			for (var i = 0; i < candidate.routes.length; i++) {
				if (candidate.routes[i].id === editor.id) {
					target = candidate.routes[i];
					break;
				}
			}
			throwIf(!target, '路由已不存在');
		} else {
			for (var j = 0; j < candidate.routes.length; j++)
				throwIf(candidate.routes[j].id === id, '路由 ID 已存在：' + id);
			target = { id: id };
			candidate.routes.push(target);
		}

		target.pattern = pattern;
		target.upstream_id = upstreamId;
		target.enabled = enabled;
		if (deviceMac)
			target.device_mac = deviceMac;
		else
			delete target.device_mac;
		if (fallbackValue === '')
			delete target.fallback_direct;
		else
			target.fallback_direct = fallbackValue === 'true';
		if (priorityText === '')
			delete target.priority;
		else
			target.priority = priority;

		return common.saveConfig(this.store, candidate, {
			successMessage: isEdit ? '路由已更新并应用' : '路由已添加并应用',
			onApplied: function() {
				self.upstreamEditor = null;
				self.routeEditor = null;
				self.testPanel = null;
				return self.refresh();
			},
			onConflictReload: function() { return self.refresh(); }
		});
	},

	deleteRoute: function(id) {
		var self = this;
		var route = findRoute(this.store.config, id);
		var label = route ? (route.pattern || id) : id;
		return common.confirm('删除路由', '确定删除路由 ' + label + '（' + id + '）？', '删除', true).then(function(ok) {
			if (!ok)
				return;
			var candidate = common.clone(self.store.config);
			candidate.routes = (candidate.routes || []).filter(function(item) {
				return item.id !== id;
			});
			return common.saveConfig(self.store, candidate, {
				successMessage: '路由已删除',
				onApplied: function() {
					self.upstreamEditor = null;
					self.routeEditor = null;
					self.testPanel = null;
					return self.refresh();
				},
				onConflictReload: function() { return self.refresh(); }
			});
		});
	},

	buildDefaultsSection: function() {
		var self = this;
		var defaults = this.store.config.route_defaults || {};
		var fallbackInput = common.checkbox(defaults.fallback_direct);
		var priorityInput = common.numberInput(defaults.priority);

		var saveButton = common.button('保存并应用默认值', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() {
				var priority = intValue(priorityInput, '默认优先级');
				var candidate = common.clone(self.store.config);
				if (!candidate.route_defaults || typeof(candidate.route_defaults) !== 'object')
					candidate.route_defaults = {};
				candidate.route_defaults.fallback_direct = !!fallbackInput.checked;
				candidate.route_defaults.priority = priority;
				return common.saveConfig(self.store, candidate, {
					successMessage: '路由默认值已应用',
					onApplied: function() {
						self.upstreamEditor = null;
						self.routeEditor = null;
						self.testPanel = null;
						return self.refresh();
					},
					onConflictReload: function() { return self.refresh(); }
				});
			});
		});

		return common.section('全局路由默认值', [
			common.formRow('回退直连', fallbackInput, '路由未显式设置 fallback_direct 时使用。'),
			common.formRow('优先级', priorityInput, '路由未显式设置 priority 时使用；整数。'),
			E('div', { 'class': 'cp-actions' }, [ saveButton ])
		]);
	}
});
