'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

var OBJECT = 'luci-capture-proxy';
var CODE_REVISION_CONFLICT = 'revision_conflict';
var CODE_RPC_FAILED = 'rpc_failed';

var api = {
	get_basic: rpc.declare({
		object: OBJECT,
		method: 'get_basic',
		params: [],
		reject: true
	}),
	apply_basic: rpc.declare({
		object: OBJECT,
		method: 'apply_basic',
		params: [ 'expected_revision', 'capture_enabled', 'web' ],
		reject: true
	})
};

function makeError(code, message, details) {
	var err = new Error(message || code || '未知错误');
	err.code = code || 'unknown_error';
	if (details !== undefined)
		err.details = details;
	return err;
}

function normalizeError(err) {
	if (err instanceof Error && err.code)
		return err;

	var source = err;
	if (err && typeof(err) === 'object' && err.error && typeof(err.error) === 'object')
		source = err.error;

	if (source && typeof(source) === 'object') {
		var out = new Error(String(source.message || source.error || '管理接口调用失败'));
		out.code = source.code || CODE_RPC_FAILED;
		if (source.details !== undefined)
			out.details = source.details;
		return out;
	}

	var fallback = new Error(source === undefined || source === null ? '管理接口调用失败' : String(source));
	fallback.code = CODE_RPC_FAILED;
	return fallback;
}

function unwrap(response) {
	if (response && typeof(response) === 'object' && !Array.isArray(response)) {
		if (Object.prototype.hasOwnProperty.call(response, 'result'))
			return response.result;
		if (response.error && typeof(response.error) === 'object')
			throw makeError(response.error.code || 'error', response.error.message || '管理接口返回错误', response.error.details);
	}
	throw makeError('invalid_response', '管理接口响应格式异常（缺少 result 或 error）');
}

function ensureBasic(result) {
	if (!result || typeof(result) !== 'object' || !result.web || !result.web_status)
		throw makeError('invalid_response', '基础设置响应缺少必要字段');
	return result;
}

function callBasic(method, params) {
	var action = api[method];
	if (!action)
		return Promise.reject(makeError('bad_request', '未知基础设置方法: ' + method));
	return Promise.resolve().then(function() {
		return action.apply(null, params || []);
	}).then(unwrap).then(ensureBasic).catch(function(err) {
		throw normalizeError(err);
	});
}

function notify(type, message) {
	if (typeof(ui.addNotification) !== 'function')
		return;
	var node = E('p', {}, [ message ]);
	// 兼容 OpenWrt 24.10 与较新的 addNotification 参数形式。
	if (ui.addNotification.length >= 3)
		ui.addNotification(null, node, null, type);
	else
		ui.addNotification(null, node, type);
}

function notifyError(err) {
	err = normalizeError(err);
	if (err.reported)
		return err;
	err.reported = true;
	var suffix = (err.code && err.code !== CODE_RPC_FAILED) ? '（' + err.code + '）' : '';
	notify('error', '操作失败：' + err.message + suffix);
	return err;
}

function valueRow(title, value, description, forId) {
	var labelAttrs = { 'class': 'cbi-value-title' };
	if (forId)
		labelAttrs['for'] = forId;
	var field = E('div', { 'class': 'cbi-value-field' }, Array.isArray(value) ? value : [ value ]);
	if (description)
		field.appendChild(E('div', { 'class': 'cbi-value-description' }, [ description ]));
	return E('div', { 'class': 'cbi-value' }, [
		E('label', labelAttrs, [ title ]),
		field
	]);
}

function splitHostPort(value) {
	var text = String(value || '').trim();
	if (!text)
		return null;

	var host = '';
	var port = '';
	if (text.charAt(0) === '[') {
		var end = text.indexOf(']');
		if (end < 0 || text.charAt(end + 1) !== ':')
			return null;
		host = text.slice(1, end);
		port = text.slice(end + 2);
	} else {
		var index = text.lastIndexOf(':');
		if (index < 0)
			return null;
		host = text.slice(0, index);
		port = text.slice(index + 1);
	}

	if (!/^\d+$/.test(port))
		return null;
	var number = parseInt(port, 10);
	if (!number || number > 65535)
		return null;
	return { host: host, port: number };
}

function bareHost(host) {
	host = String(host || '').toLowerCase();
	if (host.charAt(0) === '[' && host.charAt(host.length - 1) === ']')
		host = host.slice(1, -1);
	return host;
}

function loopbackHost(host) {
	host = bareHost(host);
	return host === 'localhost' || host === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

function wildcardHost(host) {
	host = bareHost(host);
	return host === '' || host === '0.0.0.0' || host === '::';
}

function currentHost() {
	return (window.location && window.location.hostname) ? String(window.location.hostname) : '';
}

function formatHost(host) {
	host = String(host || '');
	if (bareHost(host).indexOf(':') >= 0)
		return '[' + bareHost(host) + ']';
	return host;
}

function resolveWebEntry(status) {
	if (!status || !status.running) {
		if (status && status.last_error)
			return { url: '', reason: 'Web 控制台启动失败：' + status.last_error };
		return { url: '', reason: 'Web 控制台未运行。' };
	}

	var parsed = splitHostPort(status.bound_listen);
	if (!parsed)
		return { url: '', reason: 'Web 控制台当前监听地址无效，无法生成入口。' };

	var host = wildcardHost(parsed.host) ? currentHost() : parsed.host;
	if (!host)
		return { url: '', reason: '无法获取当前 LuCI 主机名，无法生成入口。' };
	if (loopbackHost(host) && !loopbackHost(currentHost()))
		return { url: '', reason: 'Web 控制台仅监听回环地址，当前 LuCI 主机无法直接访问；请将其监听地址改为可路由地址并重启 manager。' };

	return { url: 'http://' + formatHost(host) + ':' + parsed.port + '/', reason: '' };
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return callBasic('get_basic', []).then(function(result) {
			return { basic: result };
		}).catch(function(err) {
			err = normalizeError(err);
			notifyError(err);
			return { error: err };
		});
	},

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page' });
		if (data && data.error) {
			dom.content(this.root, [
				E('h2', {}, [ '基础设置' ]),
				E('p', {}, [ '读取基础设置失败：' + data.error.message ]),
				E('button', {
					type: 'button',
					'class': 'cbi-button cbi-button-action',
					click: function() { window.location.reload(); }
				}, [ '重新加载' ])
			]);
			return this.root;
		}
		this.store = data.basic;
		this.draw();
		return this.root;
	},

	draw: function() {
		dom.content(this.root, this.build());
	},

	setBusy: function(busy) {
		this.busy = !!busy;
		if (this.saveButton)
			this.saveButton.disabled = !!busy || !L.hasViewPermission();
	},

	build: function() {
		var self = this;
		var store = this.store || {};
		var web = store.web || {};
		var status = store.web_status || {};

		this.captureInput = E('input', {
			type: 'checkbox',
			id: 'cp-basic-capture',
			checked: store.capture_enabled ? 'checked' : null
		});
		this.listenInput = E('input', {
			type: 'text',
			id: 'cp-basic-listen',
			'class': 'cbi-input-text',
			value: web.listen || ''
		});
		this.usernameInput = E('input', {
			type: 'text',
			id: 'cp-basic-username',
			'class': 'cbi-input-text',
			value: web.username || ''
		});
		this.passwordInput = E('input', {
			type: 'password',
			id: 'cp-basic-password',
			'class': 'cbi-input-text',
			autocomplete: 'new-password',
			placeholder: '留空保持不变'
		});

		this.saveButton = E('button', {
			type: 'button',
			'class': 'cbi-button cbi-button-apply',
			click: function() { self.save(); }
		}, [ '保存并应用' ]);
		this.setBusy(this.busy);
		if (!L.hasViewPermission()) {
			this.captureInput.disabled = this.listenInput.disabled = true;
			this.usernameInput.disabled = this.passwordInput.disabled = true;
		}

		var entry = resolveWebEntry(status);
		var access = entry.url
			? [
				E('a', {
					'class': 'cbi-button cbi-button-action',
					href: entry.url,
					target: '_blank',
					rel: 'noopener noreferrer'
				}, [ '打开独立 Web' ]),
				E('div', { 'class': 'cbi-value-description' }, [ entry.url ])
			]
			: [ E('span', {}, [ entry.reason ]) ];

		var statusRows = [
			valueRow('运行状态', E('strong', {}, [ status.running ? '运行中' : '未运行' ])),
			valueRow('当前实际监听', status.bound_listen || status.listen || '未监听'),
			valueRow('打开独立 Web', access)
		];
		if (status.last_error)
			statusRows.push(valueRow('最近错误', status.last_error));
		if (status.restart_required)
			statusRows.push(valueRow('配置变更', 'Web 监听地址已修改，需重启 manager 后生效。'));

		return [
			E('h2', {}, [ '基础设置' ]),
			E('p', {}, [ '设备、上游与路由、Flows、插件、诊断和业务设置已迁移到独立 Web 控制台；本页只管理捕获总开关与 Web 入口凭据。' ]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ '捕获与 Web 凭据' ]),
				valueRow('启用全局捕获', this.captureInput, '总开关；关闭后所有设备停止捕获与 QUIC 拒绝，已缓存的 fake 租约在到期前直通。', 'cp-basic-capture'),
				valueRow('Web 监听地址', this.listenInput, '主机可留空；修改后需重启 manager 生效，端口写为 0 表示启动时由系统分配。', 'cp-basic-listen'),
				valueRow('管理员用户名', this.usernameInput, '修改后所有独立 Web 会话立即失效。', 'cp-basic-username'),
				valueRow('管理员密码', this.passwordInput, '当前状态：' + (web.password_set ? '已设置' : '未设置') + '。留空保持不变；填写新密码后替换，并使所有独立 Web 会话立即失效。', 'cp-basic-password')
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Web 控制台状态' ])
			].concat(statusRows)),
			E('div', { 'class': 'cbi-page-actions' }, [ this.saveButton ])
		];
	},

	save: function() {
		if (this.busy || !L.hasViewPermission())
			return;

		var self = this;
		var before = this.store || {};
		var oldWeb = before.web || {};
		var listen = String(this.listenInput.value || '').trim();
		var username = String(this.usernameInput.value || '').trim();
		var password = String(this.passwordInput.value || '');
		var params = {
			expected_revision: before.revision || 0,
			capture_enabled: !!this.captureInput.checked,
			web: {
				listen: listen,
				username: username,
				password: password
			}
		};

		this.setBusy(true);
		return callBasic('apply_basic', [ params.expected_revision, params.capture_enabled, params.web ]).then(function(result) {
			const listenChanged = result.web.listen !== oldWeb.listen;
			const credentialsChanged = !!password || result.web.username !== oldWeb.username;
			const restartRequired = result.web_status.restart_required || (!result.web_status.running && listenChanged);
			self.store = result;
			self.busy = false;
			self.draw();

			var parts = [ '基础设置已保存' ];
			if (credentialsChanged)
				parts.push('独立 Web 会话已失效');
			if (restartRequired)
				parts.push('Web 监听地址变更需重启 manager 后生效');
			notify('info', parts.join('；'));
		}).catch(function(err) {
			err = normalizeError(err);
			self.busy = false;

			if (err.code === CODE_REVISION_CONFLICT) {
				return callBasic('get_basic', []).then(function(fresh) {
					self.store = fresh;
					self.draw();
					notify('warning', '配置版本已变化，已重新加载基础设置，请检查后再次提交');
				}).catch(function(reloadErr) {
					self.setBusy(false);
					notifyError(reloadErr);
				});
			}

			self.setBusy(false);
			notifyError(err);
		});
	}
});
