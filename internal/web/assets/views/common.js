'use strict';
(function(CP) {

var E = CP.dom.el;

// 独立 Web 的业务方法及参数名；与 manager RPC 保持一致。
var RPC_SPEC = {
	status: [],
	get_config: [],
	apply_config: [ 'expected_revision', 'config', 'risk_acknowledged' ],
	list_flows: [ 'device_mac', 'host', 'upstream', 'method', 'protocol', 'status', 'keyword', 'since', 'until', 'offset', 'limit' ],
	flow_stats: [ 'device_mac', 'host', 'upstream', 'method', 'protocol', 'status', 'keyword', 'since', 'until', 'offset', 'limit' ],
	get_flow: [ 'id' ],
	get_flow_content: [ 'id' ],
	clear_flows: [],
	ca_cert: [],
	diagnose: [ 'device_mac', 'destination_ip', 'port', 'sni', 'host', 'method', 'alpn', 'ech' ],
	test_upstream: [ 'upstream_id', 'target_host', 'target_port' ],
	preview_request_rules: [ 'request_modification', 'method', 'url', 'headers', 'body', 'device_mac' ],
	list_clients: []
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
		var message = source.message || source.error || '管理接口调用失败';
		var out = new Error(String(message));
		out.code = source.code || 'rpc_failed';
		if (source.details !== undefined)
			out.details = source.details;
		if (source.reported)
			out.reported = true;
		if (source.cancelled)
			out.cancelled = true;
		return out;
	}

	var fallback = new Error(source === undefined || source === null ? '管理接口调用失败' : String(source));
	fallback.code = 'rpc_failed';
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

function call(method, params, signal) {
	var names = RPC_SPEC[method];
	if (!names)
		return Promise.reject(makeError('bad_request', '未知管理方法: ' + method));

	var source = params && typeof(params) === 'object' ? params : {};
	var selected = {};
	names.forEach(function(name) {
		if (Object.prototype.hasOwnProperty.call(source, name))
			selected[name] = source[name];
	});
	var request = { method: method };
	if (names.length || Object.keys(selected).length)
		request.params = selected;

	return CP.api.fetch('/api/rpc', {
		method: 'POST',
		signal,
		headers: { 'X-CSRF-Token': CP.session.csrf || '' },
		body: request
	}).then(unwrap).catch(function(err) {
		throw normalizeError(err);
	});
}

function getConfig() {
	return call('get_config', {}).then(function(result) {
		if (!result || typeof(result) !== 'object' || !result.config)
			throw makeError('invalid_response', 'get_config 响应缺少 config');
		return result;
	});
}

function clone(value) {
	return JSON.parse(JSON.stringify(value));
}

function notify(type, message) {
	CP.runtime.notify(type, message);
}

function notifyError(err) {
	err = normalizeError(err);
	if (err.cancelled || err.reported)
		return err;

	err.reported = true;
	var suffix = (err.code && err.code !== 'rpc_failed') ? '（' + err.code + '）' : '';
	notify('error', '操作失败：' + err.message + suffix);
	return err;
}

function dialog(title, contents, buttons, returnFocus) {
	var actions = (buttons || [ { label: '关闭', value: null } ]).map(function(button) {
		return {
			label: button.label,
			value: button.value,
			className: button['class'] || 'btn'
		};
	});
	return CP.runtime.modal({ title: title, content: contents, actions: actions, returnFocus });
}

function confirm(title, message, confirmLabel, danger, returnFocus) {
	return dialog(title, [ E('p', {}, [ message ]) ], [
		{ label: '取消', value: false },
		{
			label: confirmLabel || '确认',
			'class': danger ? 'cbi-button cbi-button-negative' : 'cbi-button cbi-button-action',
			value: true
		}
	], returnFocus).then(function(answer) {
		return answer === true;
	});
}

function cancelledError(message) {
	var err = makeError('cancelled', message || '已取消');
	err.cancelled = true;
	err.reported = true;
	return err;
}

function confirmRisk(err) {
	var devices = (err.details && Array.isArray(err.details.devices)) ? err.details.devices : [];
	var contents = [
		E('p', {}, [ err.message || '关闭安全基线需要显式确认风险' ]),
		devices.length
			? E('ul', {}, devices.map(function(device) {
				return E('li', {}, [ (device.name || '未命名设备') + '（' + device.mac + '）' ]);
			}))
			: E('p', { 'class': 'cp-muted' }, [ '服务端未返回设备列表。' ]),
		E('p', { 'class': 'cp-warn' }, [ '确认后本次提交会以 risk_acknowledged=true 重试一次；这些设备不再执行 eMudhra 平台封禁匹配。' ])
	];

	return dialog('确认风险', contents, [
		{ label: '取消', value: false },
		{ label: '确认风险并继续', 'class': 'cbi-button cbi-button-negative', value: true }
	]).then(function(answer) {
		if (answer !== true)
			throw cancelledError('已取消风险确认');
		return true;
	});
}

function reloadAfterConflict(err, opts) {
	opts = opts || {};
	function failed(loadErr) {
		if (loadErr.cancelled || loadErr.code === 'unauthorized' || loadErr.code === 'csrf_failed')
			throw loadErr;
		// 页面 refresh 已标注 reported 的错误不会在此重复提示。
		notifyError(loadErr);
		err.reported = true;
		notify('warning', '配置版本已变化，自动重新加载失败，请手动刷新页面后再提交');
		throw err;
	}
	return call('get_config', {}).then(function(fresh) {
		return Promise.resolve().then(function() {
			if (typeof(opts.onConflictReload) === 'function')
				return opts.onConflictReload(fresh);
		}).then(function() {
			err.reported = true;
			notify('warning', '配置版本已变化（当前修订 ' + fresh.revision + '），已重新加载配置，请检查后再次提交');
			throw err;
		}, failed);
	}, failed);
}

// 完整提交 candidate，不修改传入对象；risk 与 revision 冲突在这里统一处理。
function applyConfig(candidate, expectedRevision, opts) {
	opts = opts || {};
	var payload = {
		expected_revision: expectedRevision,
		config: candidate,
		risk_acknowledged: false
	};

	function attempt(riskAcknowledged) {
		payload.risk_acknowledged = riskAcknowledged;
		return call('apply_config', payload);
	}

	return attempt(false).catch(function(err) {
		err = normalizeError(err);

		if (err.code === 'risk_acknowledgement_required') {
			return confirmRisk(err).then(function() {
				return attempt(true).catch(function(retryErr) {
					retryErr = normalizeError(retryErr);
					if (retryErr.code === 'revision_conflict')
						return reloadAfterConflict(retryErr, opts);
					if (retryErr.code === 'risk_acknowledgement_required')
						retryErr.message = '风险确认未被服务端接受，请重新加载配置后再次提交';
					notifyError(retryErr);
					throw retryErr;
				});
			});
		}

		if (err.code === 'revision_conflict')
			return reloadAfterConflict(err, opts);

		notifyError(err);
		throw err;
	}).then(function(result) {
		if (opts.successMessage)
			notify('info', opts.successMessage);
		return result;
	});
}

// 成功后由页面通过 onApplied 重新加载 status/config 并重绘。
function saveConfig(store, candidate, opts) {
	opts = opts || {};
	return applyConfig(candidate, store.revision, {
		successMessage: opts.successMessage,
		onConflictReload: function(fresh) {
			if (typeof(opts.onConflictReload) !== 'function') {
				store.config = fresh.config;
				store.revision = fresh.revision;
				return;
			}
			return Promise.resolve().then(function() {
				return opts.onConflictReload(fresh);
			}).then(function() {
				// 页面重载成功后才同步 store，避免回调失败仍使用新 revision。
				store.config = fresh.config;
				store.revision = fresh.revision;
			});
		}
	}).then(function(result) {
		if (typeof(opts.onApplied) === 'function')
			return opts.onApplied(result);
		return result;
	});
}

// 按钮忙态与统一异常提示；task 返回 Promise。
function press(button, task) {
	if (button && button.__captureProxyBusy)
		return;

	if (button) {
		button.__captureProxyBusy = true;
		button.disabled = true;
	}

	Promise.resolve().then(task).catch(function(err) {
		notifyError(err);
	}).then(function() {
		if (button) {
			button.__captureProxyBusy = false;
			button.disabled = false;
		}
	});
}

function parseJSONParams(text, label) {
	var trimmed = String(text === undefined || text === null ? '' : text).trim();
	if (!trimmed)
		return undefined;
	try {
		return JSON.parse(trimmed);
	} catch (e) {
		throw makeError('invalid_json', (label || 'JSON 参数') + ' 不是合法 JSON：' + e.message);
	}
}

function validateMAC(value) {
	var text = String(value === undefined || value === null ? '' : value).trim();
	var hex = null;
	var match = /^([0-9a-fA-F]{2})[-:]([0-9a-fA-F]{2})[-:]([0-9a-fA-F]{2})[-:]([0-9a-fA-F]{2})[-:]([0-9a-fA-F]{2})[-:]([0-9a-fA-F]{2})$/.exec(text);
	if (match) {
		hex = match.slice(1).join('');
	} else {
		match = /^([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})$/.exec(text);
		if (!match)
			throw makeError('invalid_mac', 'MAC 格式非法，例如 02:00:00:00:00:01');
		hex = match.slice(1).join('');
	}

	var first = parseInt(hex.slice(0, 2), 16);
	if (/^0+$/.test(hex))
		throw makeError('invalid_mac', 'MAC 不能全零');
	if (first & 1)
		throw makeError('invalid_mac', 'MAC 不能是组播地址');

	var groups = [];
	for (var i = 0; i < 12; i += 2)
		groups.push(hex.slice(i, i + 2).toLowerCase());
	return groups.join(':');
}

function parseLines(text) {
	return String(text === undefined || text === null ? '' : text)
		.split(/\r?\n/)
		.map(function(line) { return line.trim(); })
		.filter(function(line) { return line.length > 0; });
}

function textLines(lines) {
	return (lines || []).join('\n');
}

// 清除优先；否则新密码非空替换，空密码保留 password_set 语义，密码不回显也不清除。
function applyUpstreamPassword(upstream, newPassword, clearPassword) {
	var value = newPassword === undefined || newPassword === null ? '' : String(newPassword);
	if (clearPassword) {
		upstream.password = '';
		upstream.password_set = false;
	} else if (value !== '') {
		upstream.password = value;
		upstream.password_set = false;
	} else if (upstream.password_set) {
		upstream.password = '';
		upstream.password_set = true;
	} else {
		delete upstream.password;
		delete upstream.password_set;
	}
	return upstream;
}

function decodeBodySample(value) {
	if (value === undefined || value === null || value === '')
		return { kind: 'empty', text: '', bytes: 0 };

	if (typeof(value) !== 'string')
		return { kind: 'base64', text: String(value), bytes: 0 };

	var binary;
	try {
		binary = atob(value);
	} catch (e) {
		return { kind: 'base64', text: value, bytes: 0 };
	}

	var bytes = new Uint8Array(binary.length);
	for (var i = 0; i < binary.length; i++)
		bytes[i] = binary.charCodeAt(i);

	var text;
	try {
		if (typeof(TextDecoder) === 'undefined')
			return { kind: 'base64', text: value, bytes: bytes.length };
		text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
	} catch (e) {
		return { kind: 'base64', text: value, bytes: bytes.length };
	}

	for (var j = 0; j < text.length; j++) {
		var code = text.charCodeAt(j);
		if (code === 0 || (code < 0x20 && code !== 9 && code !== 10 && code !== 13))
			return { kind: 'base64', text: value, bytes: bytes.length };
	}

	// TextDecoder 默认移除开头的 UTF-8 BOM；对比时仍需区分它。
	const bom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
	return { kind: 'text', text, bytes: bytes.length, bom };
}

function formatBytes(value) {
	var n = Number(value) || 0;
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1024 * 1024 * 1024)
		return (n / (1024 * 1024)).toFixed(1) + ' MiB';
	return (n / (1024 * 1024 * 1024)).toFixed(1) + ' GiB';
}

function formatTime(value) {
	if (!value)
		return '—';
	var date = new Date(value);
	if (isNaN(date.getTime()) || date.getFullYear() < 2000)
		return '—';
	return date.toLocaleString();
}

var fieldSeq = 0;

function singleControl(field) {
	if (field && typeof(field.tagName) === 'string') {
		var tag = field.tagName.toLowerCase();
		if (tag === 'input' || tag === 'select' || tag === 'textarea')
			return field;
	}
	if (field && typeof(field.querySelectorAll) === 'function') {
		var controls = field.querySelectorAll('input:not([type="hidden"]), select, textarea');
		if (controls && controls.length === 1)
			return controls[0];
	}
	return null;
}

function formRow(title, field, hint) {
	var control = singleControl(field);
	if (control && !control.id)
		control.id = 'cp-field-' + (++fieldSeq);
	var labelAttrs = { 'class': 'cbi-value-title' };
	if (control && control.id)
		labelAttrs['for'] = control.id;
	var children = [ field ];
	if (hint)
		children.push(E('div', { 'class': 'cbi-value-description' }, [ hint ]));
	return E('div', { 'class': 'cbi-value' }, [
		E('label', labelAttrs, [ title ]),
		E('div', { 'class': 'cbi-value-field' }, children)
	]);
}

function section(title, children) {
	return E('div', { 'class': 'cbi-section' }, [ E('h3', {}, [ title ]) ].concat(children || []));
}

function input(value, attrs) {
	attrs = attrs || {};
	attrs.type = attrs.type || 'text';
	attrs['class'] = 'cbi-input-text' + (attrs['class'] ? ' ' + attrs['class'] : '');
	attrs.value = (value === undefined || value === null) ? '' : String(value);
	return E('input', attrs);
}

function numberInput(value, attrs) {
	attrs = attrs || {};
	attrs.type = 'number';
	return input(value, attrs);
}

function checkbox(checked, attrs) {
	attrs = attrs || {};
	attrs.type = 'checkbox';
	attrs.checked = checked ? 'checked' : null;
	return E('input', attrs);
}

function textarea(value, attrs, rows) {
	attrs = attrs || {};
	attrs['class'] = 'cbi-input-textarea' + (attrs['class'] ? ' ' + attrs['class'] : '');
	if (!attrs.rows)
		attrs.rows = rows || 3;
	return E('textarea', attrs, [ (value === undefined || value === null) ? '' : String(value) ]);
}

function select(options, value, attrs) {
	attrs = attrs || {};
	attrs['class'] = 'cbi-input-select' + (attrs['class'] ? ' ' + attrs['class'] : '');
	return E('select', attrs, (options || []).map(function(option) {
		return E('option', {
			'value': option.value === undefined || option.value === null ? '' : String(option.value),
			'selected': String(option.value) === String(value === undefined ? '' : value) ? 'selected' : null,
			'disabled': option.disabled ? 'disabled' : null
		}, [ option.label ]);
	}));
}

function button(label, attrs, handler) {
	attrs = attrs || {};
	attrs['class'] = 'cbi-button ' + (attrs['class'] || 'cbi-button-action');
	if (handler)
		attrs.click = handler;
	return E('button', attrs, [ label ]);
}

function safeCell(value) {
	if (value === null || value === undefined)
		return [ '' ];
	if (Array.isArray(value))
		return value;
	if (typeof(value) === 'object' && typeof(value.nodeType) === 'number')
		return value;
	return [ String(value) ];
}

function kvTable(rows) {
	return E('div', { 'class': 'cp-table-scroll' }, [
		E('table', { 'class': 'table cp-kv-table' }, rows.map(function(row) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td cp-kv-key' }, safeCell(row[0])),
				E('td', { 'class': 'td' }, safeCell(row[1]))
			]);
		}))
	]);
}

function badge(text, type) {
	return E('span', { 'class': 'cp-badge cp-badge-' + (type || 'ok') }, [ text ]);
}

// 设备插件覆盖编辑器：三态启用 + JSON 参数；未知插件条目原样保留。
function pluginsEditor(plugins, existing) {
	var sources = Array.isArray(existing) ? existing : [];
	var catalog = Array.isArray(plugins) ? plugins : [];
	var known = {};
	var rows = [];
	var nodes = [];

	catalog.forEach(function(plugin) {
		known[plugin.id] = true;
		var current = null;
		for (var i = 0; i < sources.length; i++) {
			if (sources[i].id === plugin.id) {
				current = sources[i];
				break;
			}
		}

		var mode = (current && current.enabled === true) ? 'on' :
			((current && current.enabled === false) ? 'off' : 'inherit');
		var paramsText = (current && current.params !== undefined) ? JSON.stringify(current.params, null, 2) : '';

		var modeSelect = select([
			{ value: 'inherit', label: '继承全局默认（当前：' + (plugin.default_enabled ? '启用' : '禁用') + '）' },
			{ value: 'on', label: '启用', disabled: !plugin.available },
			{ value: 'off', label: '禁用' }
		], mode);

		var paramsInput = textarea(paramsText, { 'class': 'cbi-input-textarea', 'placeholder': '可选 JSON 参数' }, 2);

		rows.push({ plugin: plugin, current: current, select: modeSelect, params: paramsInput });

		var info = [
			E('strong', {}, [ plugin.name || plugin.id ]),
			'（' + plugin.id + '）',
			' ',
			plugin.available ? badge('已编译', 'ok') : badge('不可用', 'error')
		];
		if (!plugin.available)
			info.push(' ', E('span', { 'class': 'cp-warn' }, [ plugin.reason || '当前二进制未编译该插件' ]));

		nodes.push(E('div', { 'class': 'cp-plugin-row' }, [
			E('div', { 'class': 'cp-plugin-head' }, info),
			formRow('启用状态', modeSelect, plugin.available ? null : '不可用插件不能启用'),
			formRow('参数（JSON）', paramsInput, '留空表示不设置参数；提交前会做 JSON 解析校验')
		]));
	});

	var extras = sources.filter(function(item) { return !known[item.id]; });
	extras.forEach(function(item) {
		nodes.push(E('p', { 'class': 'cp-muted' }, [ '保留未识别的插件覆盖条目：' + item.id ]));
	});

	function read() {
		var result = [];

		rows.forEach(function(row) {
			var mode = row.select.value;
			var text = row.params.value.trim();
			var parsed = text ? parseJSONParams(text, '插件 ' + row.plugin.id + ' 参数') : undefined;

			if (mode === 'inherit' && !text)
				return;

			var entry = {};
			if (row.current) {
				Object.keys(row.current).forEach(function(key) {
					entry[key] = clone(row.current[key]);
				});
			}
			entry.id = row.plugin.id;

			if (mode === 'on')
				entry.enabled = true;
			else if (mode === 'off')
				entry.enabled = false;
			else
				delete entry.enabled;

			if (text)
				entry.params = parsed;
			else
				delete entry.params;

			result.push(entry);
		});

		extras.forEach(function(item) {
			result.push(clone(item));
		});

		return result;
	}

	return {
		node: E('div', { 'class': 'cp-plugin-editor' }, nodes),
		read: read
	};
}

function downloadText(filename, text, mime) {
	var blob = new Blob([ text ], { type: mime || 'application/octet-stream' });
	var url = URL.createObjectURL(blob);
	var link = document.createElement('a');
	link.href = url;
	link.download = filename;
	link.style.display = 'none';
	document.body.appendChild(link);
	link.click();
	document.body.removeChild(link);
	setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
}

function isLoopbackHost(hostname) {
	var host = String(hostname || '').toLowerCase().replace(/\.$/, '');
	return host === 'localhost' || host === '::1' || host === '[::1]' ||
		host === '0.0.0.0' || host === '::' || host === '[::]' ||
		/^127(?:\.\d{1,3}){3}$/.test(host) || /\.localhost$/.test(host);
}

function copyText(text) {
	text = String(text);
	var clipboard = window.navigator && window.navigator.clipboard;
	if (clipboard && typeof(clipboard.writeText) === 'function') {
		try {
			return Promise.resolve(clipboard.writeText(text)).catch(function() {
				return legacyCopyText(text);
			});
		} catch (_) {
			return Promise.resolve().then(function() { return legacyCopyText(text); });
		}
	}
	return Promise.resolve().then(function() { return legacyCopyText(text); });
}

function copyWithFeedback(text, successMessage) {
	return copyText(text).then(function() {
		notify('success', successMessage);
	}).catch(function(err) {
		notifyError(err);
	});
}

function legacyCopyText(text) {
	var previous = document.activeElement;
	var area = document.createElement('textarea');
	area.value = text;
	area.setAttribute('readonly', '');
	area.style.position = 'fixed';
	area.style.top = '-1000px';
	area.style.opacity = '0';
	document.body.appendChild(area);
	var copied = false;
	try {
		area.focus();
		area.select();
		copied = typeof(document.execCommand) === 'function' && document.execCommand('copy') === true;
	} catch (_) {
		copied = false;
	} finally {
		if (area.parentNode)
			area.parentNode.removeChild(area);
		if (previous && typeof(previous.focus) === 'function' && document.contains(previous))
			previous.focus();
	}
	if (!copied)
		throw makeError('copy_failed', '浏览器未允许复制，请手动选中文本复制');
	return true;
}

function openCertificateQR(trigger) {
	if (isLoopbackHost(window.location.hostname))
		return Promise.reject(makeError('invalid_certificate_origin', '请改用手机可访问的局域网地址打开控制台后再生成二维码'));
	return CP.api.fetch('/api/certificate/qr', {
		method: 'POST',
		viewScoped: true,
		headers: { 'X-CSRF-Token': CP.session.csrf || '' },
		body: {}
	}).then(function(result) {
		if (!result || typeof(result.url) !== 'string' ||
			!/^https?:\/\/[^\s/?#]+\/api\/certificate\/[A-Za-z0-9_-]+$/.test(result.url) ||
			typeof(result.qr_png) !== 'string' || result.qr_png.indexOf('data:image/png;base64,') !== 0 ||
			typeof(result.expires_at) !== 'string' || !isFinite(Date.parse(result.expires_at)))
			throw makeError('invalid_response', '证书二维码响应格式异常');
		var expires = formatTime(result.expires_at);
		var copy = button('复制下载链接', {}, function() {
			copyWithFeedback(result.url, '证书下载链接已复制');
		});
		dialog('扫码下载 CA 根证书', [
			E('div', { 'class': 'cp-cert-qr-layout' }, [
				E('div', { 'class': 'cp-cert-qr-frame' }, [
					E('img', {
						'class': 'cp-cert-qr',
						'src': result.qr_png,
						'alt': 'CA 根证书下载二维码',
						'width': '256',
						'height': '256'
					})
				]),
				E('div', { 'class': 'cp-cert-qr-help' }, [
					E('p', {}, '用手机扫描二维码即可下载 CA 根证书。下载链接到期时间：' + expires + '；过期后请关闭并重新生成。链接到期前可用于下载根证书，请勿转发给无关人员；重启服务后链接会提前失效。'),
					E('p', {}, '手机必须能访问本页使用的地址；通过 localhost 或回环地址打开控制台时，请先改用路由器的局域网 IP 地址。'),
					E('p', {}, '下载后安装并信任根证书：iOS 还需在“证书信任设置”中开启完全信任；Android 7 及以上默认不信任用户 CA，需应用自身配置。'),
					E('div', { 'class': 'cp-cert-link cp-code' }, [ result.url ]),
					E('div', { 'class': 'cp-actions' }, [ copy ])
				])
			])
		], [ { label: '关闭', value: null } ], function() {
			return trigger;
		});
	});
}

CP.common = {
	RPC_SPEC: RPC_SPEC,
	call: call,
	unwrap: unwrap,
	normalizeError: normalizeError,
	notify: notify,
	notifyError: notifyError,
	getConfig: getConfig,
	applyConfig: applyConfig,
	saveConfig: saveConfig,
	press: press,
	clone: clone,
	dialog: dialog,
	confirm: confirm,
	cancelledError: cancelledError,
	parseJSONParams: parseJSONParams,
	validateMAC: validateMAC,
	parseLines: parseLines,
	textLines: textLines,
	applyUpstreamPassword: applyUpstreamPassword,
	decodeBodySample: decodeBodySample,
	formatBytes: formatBytes,
	formatTime: formatTime,
	formRow: formRow,
	section: section,
	input: input,
	numberInput: numberInput,
	checkbox: checkbox,
	textarea: textarea,
	select: select,
	button: button,
	kvTable: kvTable,
	badge: badge,
	pluginsEditor: pluginsEditor,
	downloadText: downloadText,
	copyText: copyText,
	copyWithFeedback: copyWithFeedback,
	openCertificateQR: openCertificateQR,
	isLoopbackHost: isLoopbackHost
};
})(window.CaptureProxy);
