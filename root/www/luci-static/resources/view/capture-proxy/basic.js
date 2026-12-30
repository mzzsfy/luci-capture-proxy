'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

var OBJECT = 'luci-capture-proxy';
var CODE_REVISION_CONFLICT = 'revision_conflict';
var CODE_RPC_FAILED = 'rpc_failed';
var SERVICE_READY_TIMEOUT_MS = 20 * 1000;
var SERVICE_READY_POLL_MS = 500;
var SERVICE_READY_ATTEMPTS = Math.ceil(SERVICE_READY_TIMEOUT_MS / SERVICE_READY_POLL_MS);
// 服务启停等待（包含残留实例清理）需要覆盖 init 的 manager/guard 等待与 procd 强制终止预算。
var SERVICE_CONTROL_WAIT_SECONDS = 90;
var SERVICE_CONTROL_ATTEMPTS = Math.ceil(SERVICE_CONTROL_WAIT_SECONDS * 1000 / SERVICE_READY_POLL_MS);
var WEB_LISTEN_MIN_PORT = 0;
var WEB_LISTEN_MAX_PORT = 65535;
var WEB_USERNAME_MAX_BYTES = 64;
var WEB_PASSWORD_MIN_RUNES = 8;
var WEB_PASSWORD_MAX_BYTES = 72;
var CONTROL_CHARACTER_PATTERN = /[\u0000-\u001F\u007F-\u009F]/;
// 与 Go unicode.IsSpace 对齐，避免 JS trim 的空白集合差异。
var GO_SPACE_PATTERN = /[\t\n\v\f\r \u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]/;
var SERVICE_LOG_HINT = '如需排查详情，请查看“状态 → 系统日志”。';
var CONFIG_LOG_HINT = '请确认服务运行正常后重试；如持续失败，可查看“状态 → 系统日志”。';
var PAGE_INTRO = '本页管理服务启停、全局捕获与独立 Web 入口凭据；设备、上游与路由、Flows、插件、诊断和其它业务设置请在独立 Web 控制台中管理。';
var SERVICE_DEFAULT_NOTE = '服务默认不启动，设备重启后保持关闭；页面上的启动、停止与重启不会设置开机自启。';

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
	}),
	service_status: rpc.declare({
		object: OBJECT,
		method: 'service_status',
		params: [],
		reject: true
	}),
	service_start: rpc.declare({
		object: OBJECT,
		method: 'service_start',
		params: [],
		reject: true
	}),
	service_stop: rpc.declare({
		object: OBJECT,
		method: 'service_stop',
		params: [],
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

function ensureServiceStatus(status) {
	if (!status || typeof(status) !== 'object' || Array.isArray(status) ||
		typeof(status.running) !== 'boolean' || typeof(status.active) !== 'boolean')
		throw makeError('invalid_response', '服务状态响应缺少 running 或 active 字段');
	return status;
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

function callService(method, params) {
	var action = api[method];
	if (!action)
		return Promise.reject(makeError('bad_request', '未知服务控制方法: ' + method));
	return Promise.resolve().then(function() {
		if (method === 'service_start' || method === 'service_stop')
			return withServiceRpcTimeout(function() {
				return action.apply(null, params || []);
			});
		return action.apply(null, params || []);
	}).then(unwrap).then(function(result) {
		if (!result || typeof(result) !== 'object' || Array.isArray(result))
			throw makeError('invalid_response', '服务控制响应格式异常');
		return result;
	}).catch(function(err) {
		throw normalizeError(err);
	});
}

function withServiceRpcTimeout(run) {
	var env = L && L.env;
	if (!env)
		return run();
	var hadPrevious = Object.prototype.hasOwnProperty.call(env, 'rpctimeout');
	var previous = env.rpctimeout;
	var current = Number(previous);
	if (!isFinite(current) || current < SERVICE_CONTROL_WAIT_SECONDS)
		env.rpctimeout = SERVICE_CONTROL_WAIT_SECONDS;
	function restore() {
		if (hadPrevious)
			env.rpctimeout = previous;
		else
			delete env.rpctimeout;
	}
	try {
		return Promise.resolve(run()).then(function(value) {
			restore();
			return value;
		}, function(err) {
			restore();
			throw err;
		});
	} catch (err) {
		restore();
		throw err;
	}
}

function delay(ms) {
	return new Promise(function(resolve) {
		setTimeout(resolve, ms);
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

function hasWritePermission() {
	return !!(L && typeof(L.hasViewPermission) === 'function' && L.hasViewPermission());
}

function uiError(err, title, hint) {
	err = normalizeError(err);
	return { title: title, message: err.message, hint: hint || '' };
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

function pageButton(label, className, handler) {
	return E('button', {
		type: 'button',
		'class': 'cbi-button ' + className,
		click: handler
	}, [ label ]);
}

function alertNode(type, title, messages, actions) {
	var children = [];
	if (title)
		children.push(E('h4', {}, [ title ]));
	(messages || []).forEach(function(message) {
		if (message !== null && message !== undefined && message !== '')
			children.push(E('p', {}, [ message ]));
	});
	if (actions && actions.length)
		children.push(E('div', { 'class': 'button-row' }, actions));
	var attrs = { 'class': 'alert-message ' + type };
	if (type === 'error')
		attrs.role = 'alert';
	return E('div', attrs, children);
}

function setNodeText(node, text) {
	if (!node)
		return;
	dom.content(node, text ? [ E('span', {}, [ text ]) ] : []);
}

function trimSpace(value) {
	var text = String(value === null || value === undefined ? '' : value);
	var start = 0;
	var end = text.length;
	while (start < end && GO_SPACE_PATTERN.test(text.charAt(start)))
		start++;
	while (end > start && GO_SPACE_PATTERN.test(text.charAt(end - 1)))
		end--;
	return text.slice(start, end);
}

function splitHostPort(value) {
	var text = trimSpace(value);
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

function hasUnpairedSurrogate(value) {
	for (var i = 0; i < value.length; i++) {
		var code = value.charCodeAt(i);
		if (code >= 0xD800 && code <= 0xDBFF) {
			if (i + 1 < value.length) {
				var next = value.charCodeAt(i + 1);
				if (next >= 0xDC00 && next <= 0xDFFF) {
					i++;
					continue;
				}
			}
			return true;
		}
		if (code >= 0xDC00 && code <= 0xDFFF)
			return true;
	}
	return false;
}

function utf8Length(value) {
	var bytes = 0;
	for (var i = 0; i < value.length; i++) {
		var code = value.charCodeAt(i);
		if (code < 0x80)
			bytes += 1;
		else if (code < 0x800)
			bytes += 2;
		else if (code >= 0xD800 && code <= 0xDBFF && i + 1 < value.length &&
			value.charCodeAt(i + 1) >= 0xDC00 && value.charCodeAt(i + 1) <= 0xDFFF) {
			bytes += 4;
			i++;
		} else
			bytes += 3;
	}
	return bytes;
}

function runeCount(value) {
	var count = 0;
	for (var i = 0; i < value.length; i++) {
		if (value.charCodeAt(i) >= 0xD800 && value.charCodeAt(i) <= 0xDBFF &&
			i + 1 < value.length && value.charCodeAt(i + 1) >= 0xDC00 && value.charCodeAt(i + 1) <= 0xDFFF)
			i++;
		count++;
	}
	return count;
}

function isIPv4(host) {
	var parts = String(host || '').split('.');
	if (parts.length !== 4)
		return false;
	for (var i = 0; i < parts.length; i++) {
		if (!/^\d{1,3}$/.test(parts[i]))
			return false;
		if (parts[i].length > 1 && parts[i].charAt(0) === '0')
			return false;
		if (Number(parts[i]) > 255)
			return false;
	}
	return true;
}

function isIPv6(host) {
	host = String(host || '');
	if (!host || host.indexOf(':') < 0 || /[\s\[\]\/]/.test(host))
		return false;
	var zoneIndex = host.indexOf('%');
	if (zoneIndex >= 0) {
		if (zoneIndex === host.length - 1 || host.indexOf('%', zoneIndex + 1) >= 0)
			return false;
		host = host.slice(0, zoneIndex);
	}
	if (host.indexOf('.') >= 0) {
		var lastColon = host.lastIndexOf(':');
		if (lastColon < 0)
			return false;
		var ipv4 = host.slice(lastColon + 1);
		if (!isIPv4(ipv4))
			return false;
		var octets = ipv4.split('.');
		var high = ((Number(octets[0]) << 8) | Number(octets[1])).toString(16);
		var low = ((Number(octets[2]) << 8) | Number(octets[3])).toString(16);
		host = host.slice(0, lastColon + 1) + high + ':' + low;
	}
	if (host.indexOf('.') >= 0)
		return false;
	var doubleIndex = host.indexOf('::');
	if (doubleIndex >= 0 && host.indexOf('::', doubleIndex + 2) >= 0)
		return false;
	function groups(text) {
		if (text === '')
			return [];
		var list = text.split(':');
		for (var i = 0; i < list.length; i++) {
			if (!/^[0-9a-fA-F]{1,4}$/.test(list[i]))
				return null;
		}
		return list;
	}
	var left = doubleIndex >= 0 ? host.slice(0, doubleIndex) : host;
	var right = doubleIndex >= 0 ? host.slice(doubleIndex + 2) : '';
	var parsedLeft = groups(left);
	var parsedRight = groups(right);
	if (!parsedLeft || !parsedRight)
		return false;
	var total = parsedLeft.length + parsedRight.length;
	return doubleIndex >= 0 ? total < 8 : total === 8;
}

function isIPAddress(host) {
	return isIPv4(host) || isIPv6(host);
}

function parseListenInput(raw) {
	var text = trimSpace(raw);
	if (!text)
		return { error: '请输入 Web 监听地址。' };
	var host;
	var portText;
	if (text.charAt(0) === '[') {
		var end = text.indexOf(']');
		if (end < 0 || text.charAt(end + 1) !== ':')
			return { error: 'Web 监听地址必须为 host:port 格式。' };
		host = text.slice(1, end);
		portText = text.slice(end + 2);
	} else {
		var index = text.lastIndexOf(':');
		if (index < 0 || text.indexOf(':') !== index)
			return { error: 'Web 监听地址必须为 host:port 格式。' };
		host = text.slice(0, index);
		portText = text.slice(index + 1);
	}
	var portError = 'Web 监听端口必须为 ' + WEB_LISTEN_MIN_PORT + '–' + WEB_LISTEN_MAX_PORT + ' 的数字。';
	if (!portText || !/^\d+$/.test(portText))
		return { error: portError };
	var port = Number(portText);
	if (!isFinite(port) || port < WEB_LISTEN_MIN_PORT || port > WEB_LISTEN_MAX_PORT)
		return { error: portError };
	if (host === '' || host.toLowerCase() === 'localhost' || isIPAddress(host))
		return { host: host, port: port };
	return { error: 'Web 监听主机只能留空、localhost 或 IP 地址。' };
}

function validateListen(raw) {
	var parsed = parseListenInput(raw);
	return parsed.error ? parsed.error : '';
}

function validateUsername(raw) {
	var value = trimSpace(raw);
	if (!value)
		return '请输入管理员用户名。';
	if (utf8Length(value) > WEB_USERNAME_MAX_BYTES)
		return '管理员用户名不能超过 ' + WEB_USERNAME_MAX_BYTES + ' 字节。';
	if (hasUnpairedSurrogate(value))
		return '管理员用户名必须为合法 UTF-8。';
	if (CONTROL_CHARACTER_PATTERN.test(value))
		return '管理员用户名不能包含控制字符。';
	return '';
}

function validatePassword(raw) {
	var value = String(raw === null || raw === undefined ? '' : raw);
	if (!value)
		return '';
	if (hasUnpairedSurrogate(value))
		return '管理员密码必须为合法 UTF-8。';
	if (trimSpace(value) === '')
		return '管理员密码不能为空或全为空白。';
	if (runeCount(value) < WEB_PASSWORD_MIN_RUNES)
		return '管理员密码至少需要 ' + WEB_PASSWORD_MIN_RUNES + ' 个字符。';
	if (utf8Length(value) > WEB_PASSWORD_MAX_BYTES)
		return '管理员密码不能超过 ' + WEB_PASSWORD_MAX_BYTES + ' 字节。';
	if (CONTROL_CHARACTER_PATTERN.test(value))
		return '管理员密码不能包含控制字符。';
	return '';
}

function validateDraftValues(draft) {
	var errors = {};
	draft = draft || {};
	var listenError = validateListen(draft.listen);
	if (listenError)
		errors.listen = listenError;
	var usernameError = validateUsername(draft.username);
	if (usernameError)
		errors.username = usernameError;
	var passwordError = validatePassword(draft.password);
	if (passwordError)
		errors.password = passwordError;
	return errors;
}

function draftDiffersFromStore(draft, store) {
	if (!draft || !store)
		return false;
	var web = store.web || {};
	return !!draft.capture_enabled !== !!store.capture_enabled ||
		trimSpace(draft.listen || '') !== trimSpace(web.listen || '') ||
		trimSpace(draft.username || '') !== trimSpace(web.username || '') ||
		String(draft.password || '') !== '';
}

function fetchPageData() {
	return callService('service_status', []).then(function(status) {
		ensureServiceStatus(status);
		if (!status.running)
			return { service: status, basic: null };
		return callBasic('get_basic', []).then(function(basic) {
			return { service: status, basic: basic };
		}, function(err) {
			return {
				service: status,
				basic: null,
				configError: uiError(err, '基础设置读取失败', CONFIG_LOG_HINT)
			};
		});
	}).catch(function(err) {
		return {
			service: null,
			basic: null,
			serviceError: uiError(err, '读取服务状态失败', SERVICE_LOG_HINT)
		};
	});
}

function isServiceTransition(activity) {
	return activity === 'start' || activity === 'stop' || activity === 'restart' || activity === 'refresh';
}

function serviceFailureTitle(kind) {
	if (kind === 'stop')
		return '停止服务失败';
	if (kind === 'restart')
		return '重启服务失败';
	return '启动服务失败';
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	beforeUnloadBound: false,

	load: function() {
		return fetchPageData();
	},

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page' });
		this.applyLoadedData(data || {});
		this.bindBeforeUnload();
		this.draw();
		return this.root;
	},

	applyLoadedData: function(data) {
		this.service = data.service || null;
		this.serviceKnown = !!(this.service && typeof(this.service.running) === 'boolean' &&
			typeof(this.service.active) === 'boolean');
		this.serviceRunning = this.serviceKnown ? this.service.running : false;
		this.serviceActive = this.serviceKnown ? this.service.active : false;
		this.store = data.basic || null;
		this.serviceError = data.serviceError || null;
		this.configError = data.configError || null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
	},

	bindBeforeUnload: function() {
		if (this.beforeUnloadBound || !window || typeof(window.addEventListener) !== 'function')
			return;
		this.beforeUnloadBound = true;
		var self = this;
		window.addEventListener('beforeunload', function(event) {
			if (!self.isDirty() && !self.busy)
				return;
			if (event) {
				event.preventDefault();
				event.returnValue = '';
			}
			return '';
		});
	},

	clearFormRefs: function() {
		this.captureInput = undefined;
		this.listenInput = undefined;
		this.usernameInput = undefined;
		this.passwordInput = undefined;
		this.saveButton = undefined;
		this.revertButton = undefined;
		this.dirtyIndicator = undefined;
		this.saveFeedbackNode = undefined;
		this.serviceRestartButton = undefined;
		this.serviceRestartHint = undefined;
		this.fieldInputs = {};
		this.fieldErrors = {};
		this.fieldWrappers = {};
	},

	draw: function() {
		this.clearFormRefs();
		var nodes = [
			E('h2', {}, [ '基础设置' ]),
			E('p', {}, [ PAGE_INTRO ])
		];
		if (!hasWritePermission()) {
			nodes.push(alertNode('notice', '只读模式', [
				'当前账号只能查看状态与基础设置，不能启动、停止、重启或保存。最终写入权限由服务端权限配置决定。'
			], []));
		}
		if (!this.serviceKnown) {
			nodes.push(this.buildServiceSection());
		} else {
			nodes.push(this.buildServiceSection());
			if (this.serviceRunning && !isServiceTransition(this.activity)) {
				if (this.store) {
					nodes.push(this.buildWebSection());
					nodes.push(this.buildConfigSection());
				} else if (this.configError) {
					nodes.push(this.buildConfigErrorSection());
				}
			}
		}
		dom.content(this.root, nodes);
		this.updateRestartState();
	},

	serviceStateLabel: function() {
		if (this.activity === 'start')
			return this.startPending ? '正在清理残留并启动服务…' : '正在启动服务…';
		if (this.activity === 'stop')
			return '正在停止服务…';
		if (this.activity === 'restart')
			return '正在重启服务…';
		if (this.activity === 'refresh')
			return '正在刷新状态…';
		if (!this.serviceKnown)
			return '无法确认服务状态';
		if (this.serviceRunning)
			return '服务运行中';
		if (this.serviceActive)
			return '服务未就绪（后台实例存在）';
		return '服务已停止';
	},

	serviceStateDescription: function() {
		if (this.activity === 'start')
			return this.startPending
				? '正在清理残留实例，并等待服务重新启动。'
				: '正在启动服务并等待管理接口就绪。';
		if (this.activity === 'stop')
			return '正在停止服务并等待后台实例和残留清理完成。';
		if (this.activity === 'restart')
			return this.restartStage === 'start'
				? '正在重启服务：正在启动服务并等待管理接口就绪。'
				: '正在重启服务：正在停止当前实例并等待清理完成。';
		if (this.activity === 'refresh')
			return '正在重新读取服务状态与基础设置。';
		if (!this.serviceKnown)
			return '无法读取服务状态，暂不能执行服务操作。请重试读取。';
		if (this.serviceRunning)
			return '服务正在运行。可停止或重启服务，并修改下方基础设置。停止会关闭独立 Web、MCP 与捕获并清理网络规则。';
		if (this.serviceActive)
			return '检测到后台实例尚未退出或正在等待重启，管理接口暂不可用。启动服务会先清理残留，停止服务会清理并保持关闭。';
		return '服务已停止，独立 Web、MCP 与捕获不可用。启动服务后可读取并修改基础设置。';
	},

	buildServiceSection: function() {
		var self = this;
		var nodes = [
			E('h3', {}, [ '服务状态' ]),
			valueRow('服务状态', E('strong', {}, [ this.serviceStateLabel() ])),
			E('p', {}, [ this.serviceStateDescription() ]),
			E('p', {}, [ SERVICE_DEFAULT_NOTE ])
		];
		var actions = [];
		if (this.serviceError) {
			var errorActions = [];
			if (!this.serviceKnown && !this.busy) {
				errorActions.push(pageButton('重试', 'cbi-button cbi-button-action', function() {
					self.refreshState({ announce: false });
				}));
			}
			nodes.push(alertNode('error', this.serviceError.title,
				[ this.serviceError.message, this.serviceError.hint ], errorActions));
		}
		if (this.serviceKnown && this.activity !== 'restart') {
			var disabled = this.busy || !hasWritePermission();
			if (!this.serviceRunning) {
				var startButton = pageButton('启动服务', 'cbi-button-action', function() {
					self.startService();
				});
				startButton.disabled = disabled;
				actions.push(startButton);
			}
			if (this.serviceRunning || this.serviceActive) {
				var stopButton = pageButton('停止服务', 'cbi-button-negative', function() {
					self.requestStop();
				});
				stopButton.disabled = disabled;
				actions.push(stopButton);
			}
			if (this.serviceRunning) {
				this.serviceRestartButton = pageButton('重启服务', 'cbi-button-negative', function() {
					self.requestRestart();
				});
				this.serviceRestartButton.disabled = disabled;
				actions.push(this.serviceRestartButton);
			}
			var refreshButton = pageButton('刷新状态', 'cbi-button-action', function() {
				self.requestRefresh();
			});
			refreshButton.disabled = this.busy;
			actions.push(refreshButton);
		}
		if (actions.length)
			nodes.push(E('div', { 'class': 'cbi-page-actions' }, actions));
		if (this.serviceRestartButton) {
			this.serviceRestartHint = E('div', { 'class': 'cbi-value-description' }, []);
			nodes.push(this.serviceRestartHint);
		}
		return E('div', { 'class': 'cbi-section' }, nodes);
	},

	buildConfigErrorSection: function() {
		var self = this;
		var error = this.configError;
		if (!error)
			return E('div', {});
		var retry = pageButton('重试', 'cbi-button-action', function() {
			self.refreshState({ announce: false });
		});
		retry.disabled = this.busy;
		return E('div', { 'class': 'cbi-section' }, [
			alertNode('error', error.title, [ error.message, error.hint ], [ retry ])
		]);
	},

	buildWebSection: function() {
		var self = this;
		var store = this.store || {};
		var web = store.web || {};
		var status = store.web_status || {};
		var rows = [];
		var bindingAlert = null;

		if (status.running) {
			rows.push(valueRow('运行状态', E('strong', {}, [ '运行中' ])));
			rows.push(valueRow('当前实际监听', status.bound_listen || '未确认（缺少实际绑定地址）'));
			var entry = resolveWebEntry(status);
			if (entry.url) {
				rows.push(valueRow('打开独立 Web', [
					E('a', {
						'class': 'cbi-button cbi-button-action',
						href: entry.url,
						target: '_blank',
						rel: 'noopener noreferrer'
					}, [ '打开独立 Web' ]),
					E('div', { 'class': 'cbi-value-description' }, [ entry.url ])
				]));
			} else {
				rows.push(valueRow('打开独立 Web', E('span', {}, [ entry.reason ])));
			}
			if (status.last_error)
				rows.push(valueRow('最近错误', status.last_error));
			if (status.restart_required) {
				bindingAlert = alertNode('warning', 'Web 监听地址需要重启服务后生效。', [
					'当前实例监听地址为 ' + (status.listen || '未确认') +
						'，已保存的监听地址为 ' + (web.listen || '未填写') + '。',
					'保存不会自动重启；请在服务状态区确认“重启服务”，将先停止服务，再启动并重新读取配置。'
				], []);
			}
		} else {
			rows.push(valueRow('运行状态', E('strong', {}, [ '未运行' ])));
			if (status.last_error) {
				bindingAlert = alertNode('error', 'Web 控制台启动失败', [
					status.last_error,
					'排除监听地址占用或配置问题后，请在服务状态区确认“重启服务”重试。'
				], []);
			} else {
				bindingAlert = alertNode('warning', 'Web 控制台尚未就绪', [
					'当前服务运行中，但未确认 Web 运行状态，也没有记录到启动错误。请稍后刷新状态确认。'
				], []);
			}
		}

		var children = [ E('h3', {}, [ '独立 Web 控制台' ]) ].concat(rows);
		if (bindingAlert)
			children.push(bindingAlert);
		return E('div', { 'class': 'cbi-section' }, children);
	},

	buildFieldRow: function(field, title, control, description) {
		var errorNode = E('div', {
			id: 'cp-basic-' + field + '-error',
			'class': 'cbi-value-description'
		}, []);
		var wrapper = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'cp-basic-' + field }, [ title ]),
			E('div', { 'class': 'cbi-value-field' }, [
				control,
				E('div', { 'class': 'cbi-value-description' }, [ description ]),
				errorNode
			])
		]);
		this.fieldErrors[field] = errorNode;
		this.fieldWrappers[field] = wrapper;
		return wrapper;
	},

	buildConfigSection: function() {
		var self = this;
		var store = this.store || {};
		var web = store.web || {};
		var draft = this.draft || {};
		var disabled = this.busy || !hasWritePermission();
		var captureValue = Object.prototype.hasOwnProperty.call(draft, 'capture_enabled')
			? draft.capture_enabled : store.capture_enabled;
		var listenValue = Object.prototype.hasOwnProperty.call(draft, 'listen')
			? draft.listen : (web.listen || '');
		var usernameValue = Object.prototype.hasOwnProperty.call(draft, 'username')
			? draft.username : (web.username || '');
		var passwordValue = Object.prototype.hasOwnProperty.call(draft, 'password')
			? draft.password : '';

		this.fieldInputs = {};

		this.captureInput = E('input', {
			type: 'checkbox',
			id: 'cp-basic-capture',
			checked: captureValue ? 'checked' : null
		});
		this.captureInput.disabled = disabled;
		this.captureInput.addEventListener('change', function() {
			self.handleFieldEdit('capture');
		});
		this.fieldInputs.capture = this.captureInput;

		this.listenInput = E('input', {
			type: 'text',
			id: 'cp-basic-listen',
			'class': 'cbi-input-text',
			value: listenValue,
			autocomplete: 'off',
			'aria-describedby': 'cp-basic-listen-error'
		});
		this.listenInput.disabled = disabled;
		this.listenInput.addEventListener('input', function() {
			self.handleFieldEdit('listen');
		});
		this.listenInput.addEventListener('blur', function() {
			self.handleFieldBlur('listen');
		});
		this.fieldInputs.listen = this.listenInput;

		this.usernameInput = E('input', {
			type: 'text',
			id: 'cp-basic-username',
			'class': 'cbi-input-text',
			value: usernameValue,
			autocomplete: 'off',
			'aria-describedby': 'cp-basic-username-error'
		});
		this.usernameInput.disabled = disabled;
		this.usernameInput.addEventListener('input', function() {
			self.handleFieldEdit('username');
		});
		this.usernameInput.addEventListener('blur', function() {
			self.handleFieldBlur('username');
		});
		this.fieldInputs.username = this.usernameInput;

		this.passwordInput = E('input', {
			type: 'password',
			id: 'cp-basic-password',
			'class': 'cbi-input-text',
			autocomplete: 'new-password',
			placeholder: '留空保持不变',
			value: passwordValue,
			'aria-describedby': 'cp-basic-password-error'
		});
		this.passwordInput.disabled = disabled;
		this.passwordInput.addEventListener('input', function() {
			self.handleFieldEdit('password');
		});
		this.passwordInput.addEventListener('blur', function() {
			self.handleFieldBlur('password');
		});
		this.fieldInputs.password = this.passwordInput;

		var captureRow = valueRow('启用全局捕获', this.captureInput,
			'保存后立即生效。关闭后所有设备停止捕获与 QUIC 拒绝，已缓存 fake 租约在到期前直通。', 'cp-basic-capture');
		var listenRow = this.buildFieldRow('listen', 'Web 监听地址', this.listenInput,
			'格式为 host:port；主机可留空（监听所有接口）、localhost 或 IP 地址，IPv6 使用方括号。端口范围 ' +
			WEB_LISTEN_MIN_PORT + '–' + WEB_LISTEN_MAX_PORT + '；修改后需重启服务生效。');
		var usernameRow = this.buildFieldRow('username', '管理员用户名', this.usernameInput,
			'保存后立即生效；修改用户名会使所有独立 Web 会话立即失效。必填，最多 ' +
			WEB_USERNAME_MAX_BYTES + ' 字节，不能包含控制字符。');
		var passwordDescription = '当前状态：' + (web.password_set ? '已设置' : '未设置') +
			'。留空保持不变；填写后替换密码，并使所有独立 Web 会话立即失效。至少 ' +
			WEB_PASSWORD_MIN_RUNES + ' 个字符、最多 ' + WEB_PASSWORD_MAX_BYTES +
			' 字节，不能全为空白或包含控制字符。';
		var passwordRow = this.buildFieldRow('password', '管理员密码', this.passwordInput, passwordDescription);

		this.revertButton = pageButton('撤销修改', 'cbi-button-reset', function() {
			self.revertChanges();
		});
		this.saveButton = pageButton('保存更改', 'cbi-button-apply', function() {
			self.save();
		});
		this.dirtyIndicator = E('div', { 'class': 'cbi-value-description' }, []);
		this.saveFeedbackNode = E('div', { id: 'cp-basic-save-feedback' }, []);

		var nodes = [];
		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ '全局捕获' ]),
			captureRow
		]));
		var adminNodes = [
			E('h3', {}, [ '独立 Web 管理员' ]),
			listenRow,
			usernameRow,
			passwordRow
		];
		if (!web.password_set) {
			adminNodes.push(alertNode('warning', '尚未设置管理员密码。', [
				'留空保存不会设置密码；如需独立 Web 登录，请填写新密码后保存。'
			], []));
		}
		nodes.push(E('div', { 'class': 'cbi-section' }, adminNodes));
		nodes.push(E('div', { 'class': 'cbi-section' }, [
			this.dirtyIndicator,
			E('div', { 'class': 'cbi-page-actions' }, [ this.revertButton, this.saveButton ]),
			this.saveFeedbackNode
		]));

		this.applyFieldErrors();
		this.updateFormState();
		return E('div', { 'class': 'cbi-section' }, nodes);
	},

	isDirty: function() {
		var draft = this.captureInput ? this.readDraftIfAny() : this.draft;
		return draftDiffersFromStore(draft, this.store);
	},

	readDraftIfAny: function() {
		if (!this.captureInput || !this.listenInput || !this.usernameInput || !this.passwordInput)
			return this.draft;
		return {
			capture_enabled: !!this.captureInput.checked,
			listen: String(this.listenInput.value || ''),
			username: String(this.usernameInput.value || ''),
			password: String(this.passwordInput.value || '')
		};
	},

	handleFieldEdit: function(field) {
		if (this.busy || !hasWritePermission())
			return;
		this.draft = this.readDraftIfAny();
		this.saveOutcome = null;
		this.saveError = null;
		if (field !== 'capture' && (this.touched[field] || this.errors[field]))
			this.validateField(field);
		if (this.showValidationSummary && !this.hasFieldErrors())
			this.showValidationSummary = false;
		this.updateFormState();
	},

	handleFieldBlur: function(field) {
		if (!this.captureInput)
			return;
		this.draft = this.readDraftIfAny();
		this.touched[field] = true;
		this.validateField(field);
		this.updateFormState();
	},

	validateField: function(field) {
		if (!this.draft)
			this.draft = this.readDraftIfAny() || {};
		var message = '';
		if (field === 'listen')
			message = validateListen(this.draft.listen);
		else if (field === 'username')
			message = validateUsername(this.draft.username);
		else if (field === 'password')
			message = validatePassword(this.draft.password);
		if (message)
			this.errors[field] = message;
		else
			delete this.errors[field];
	},

	validateDraft: function(draft) {
		return validateDraftValues(draft);
	},

	hasFieldErrors: function() {
		return Object.keys(this.errors || {}).length > 0;
	},

	focusFirstError: function() {
		var fields = [ 'listen', 'username', 'password' ];
		for (var i = 0; i < fields.length; i++) {
			if (this.errors[fields[i]]) {
				var input = this.fieldInputs[fields[i]];
				if (input && typeof(input.focus) === 'function')
					input.focus();
				return;
			}
		}
	},

	applyFieldErrors: function() {
		var fields = [ 'listen', 'username', 'password' ];
		for (var i = 0; i < fields.length; i++) {
			var field = fields[i];
			var message = this.errors ? this.errors[field] : '';
			var errorNode = this.fieldErrors[field];
			var wrapper = this.fieldWrappers[field];
			var input = this.fieldInputs[field];
			if (errorNode)
				dom.content(errorNode, message ? [ E('span', {}, [ message ]) ] : []);
			if (wrapper)
				wrapper.setAttribute('class', 'cbi-value' + (message ? ' cbi-value-error' : ''));
			if (input) {
				if (message)
					input.setAttribute('aria-invalid', 'true');
				else
					input.removeAttribute('aria-invalid');
			}
		}
	},

	updateFormState: function() {
		var writable = hasWritePermission();
		var dirty = this.isDirty();
		if (this.dirtyIndicator)
			setNodeText(this.dirtyIndicator, dirty ? '有未保存的修改。' : '没有未保存的修改。');
		if (this.saveButton) {
			var label = (this.busy && this.activity === 'save') ? '正在保存…'
				: (this.busy && this.activity === 'conflict') ? '正在读取最新配置…'
					: '保存更改';
			setNodeText(this.saveButton, label);
			this.saveButton.disabled = this.busy || !writable || !this.store || !dirty || !!this.conflict;
		}
		if (this.revertButton)
			this.revertButton.disabled = this.busy || !writable || !dirty || !!this.conflict;
		this.applyFieldErrors();
		this.updateRestartState();
		this.renderSaveFeedback();
	},

	updateRestartState: function() {
		if (!this.serviceRestartButton)
			return;
		var writable = hasWritePermission();
		var dirty = this.isDirty();
		var hint = '';
		if (!writable)
			hint = '当前账号为只读，不能重启服务。';
		else if (this.conflict)
			hint = '请先重新加载最新配置或确认覆盖，再重启服务。';
		else if (dirty)
			hint = '请先保存或撤销未保存的修改，再重启服务。';
		else if (this.busy)
			hint = '操作进行中，暂不能重启服务。';
		else if (!this.serviceRunning)
			hint = '服务当前未运行。';
		this.serviceRestartButton.disabled = !writable || dirty || !!this.conflict || this.busy || !this.serviceRunning;
		if (this.serviceRestartHint)
			setNodeText(this.serviceRestartHint, hint);
	},

	renderSaveFeedback: function() {
		if (!this.saveFeedbackNode)
			return;
		var self = this;
		var nodes = [];
		if (this.busy && this.activity === 'save') {
			nodes.push(alertNode('info', null, [ '正在保存基础设置，请稍候…' ], []));
		} else if (this.busy && this.activity === 'conflict') {
			nodes.push(alertNode('info', null, [ '正在读取最新配置…' ], []));
		} else if (this.conflict) {
			if (this.conflict.latestReady) {
				nodes.push(alertNode('warning', '配置版本已变化', [
					'保存时配置已被其它操作更新。当前输入已保留，请选择重新加载最新配置，或确认覆盖最新配置后重试。'
				], [
					pageButton('重新加载最新配置', 'cbi-button-action', function() {
						self.reloadLatest();
					}),
					pageButton('覆盖最新配置并重试', 'cbi-button-negative', function() {
						self.requestOverwrite();
					})
				]));
			} else {
				var message = this.conflict.error ? this.conflict.error.message : '读取最新配置失败。';
				nodes.push(alertNode('error', '读取最新配置失败', [
					'配置版本已变化，但重新读取最新配置失败：' + message,
					'当前输入已保留，请重试读取最新配置。'
				], [
					pageButton('重试读取最新配置', 'cbi-button-action', function() {
						self.retryLatest();
					})
				]));
			}
		} else if (this.saveError) {
			nodes.push(alertNode('error', this.saveError.title,
				[ this.saveError.message, this.saveError.hint ], []));
		} else if (this.saveOutcome) {
			var actions = [];
			if (this.saveOutcome.needsRestart) {
				actions.push(pageButton('重启服务', 'cbi-button-negative', function() {
					self.requestRestart();
				}));
			}
			nodes.push(alertNode(this.saveOutcome.type, '基础设置已保存',
				this.saveOutcome.items, actions));
		} else if (this.showValidationSummary && this.hasFieldErrors()) {
			var labels = [];
			if (this.errors.listen)
				labels.push('Web 监听地址');
			if (this.errors.username)
				labels.push('管理员用户名');
			if (this.errors.password)
				labels.push('管理员密码');
			nodes.push(alertNode('error', null, [
				'请修正以下字段后再保存：' + labels.join('、') + '。'
			], []));
		}
		dom.content(this.saveFeedbackNode, nodes);
	},

	revertChanges: function() {
		if (this.busy || !hasWritePermission() || !this.store || this.conflict || !this.isDirty())
			return;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.saveError = null;
		this.saveOutcome = null;
		this.draw();
	},

	save: function() {
		if (this.busy || !hasWritePermission() || !this.store || !this.captureInput || !this.serviceRunning || this.conflict)
			return Promise.resolve();
		this.draft = this.readDraftIfAny();
		if (!draftDiffersFromStore(this.draft, this.store))
			return Promise.resolve();
		this.saveOutcome = null;
		this.saveError = null;
		var errors = this.validateDraft(this.draft);
		if (Object.keys(errors).length) {
			this.errors = errors;
			this.touched = { listen: true, username: true, password: true };
			this.showValidationSummary = true;
			this.updateFormState();
			this.focusFirstError();
			return Promise.resolve();
		}
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		return this.submitSave(this.draft);
	},

	submitSave: function(draft) {
		var self = this;
		var before = this.store;
		var web = before.web || {};
		var listen = trimSpace(draft.listen || '');
		var username = trimSpace(draft.username || '');
		var password = String(draft.password || '');
		var capture = !!draft.capture_enabled;
		this.draft = draft;
		this.errors = {};
		this.showValidationSummary = false;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.busy = true;
		this.activity = 'save';
		this.draw();
		return callBasic('apply_basic', [
			before.revision || 0,
			capture,
			{ listen: listen, username: username, password: password }
		]).then(function(result) {
			return self.completeSave(before, draft, result);
		}, function(err) {
			return self.handleSaveFailure(err, before, draft);
		});
	},

	completeSave: function(before, submitted, result) {
		var beforeWeb = before.web || {};
		var resultWeb = result.web || {};
		var status = result.web_status || {};
		var captureChanged = !!before.capture_enabled !== !!result.capture_enabled;
		var credentialsChanged = String(submitted.password || '') !== '' ||
			String(beforeWeb.username || '') !== String(resultWeb.username || '');
		var listenChanged = String(beforeWeb.listen || '') !== String(resultWeb.listen || '');
		var needsRestart = !!status.restart_required || (!status.running && listenChanged);
		var items = [];
		if (captureChanged)
			items.push('全局捕获已' + (result.capture_enabled ? '开启' : '关闭') + '，立即生效。');
		if (credentialsChanged)
			items.push('独立 Web 管理员凭据已更新，现有独立 Web 会话已失效。');
		if (needsRestart)
			items.push('Web 监听地址需要重启服务后生效。');
		this.store = result;
		this.saveOutcome = {
			type: needsRestart ? 'warning' : 'success',
			items: items,
			needsRestart: needsRestart
		};
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.saveError = null;
		this.conflict = null;
		this.busy = false;
		this.activity = '';
		this.draw();
		notify('info', '基础设置已保存');
		return result;
	},

	handleSaveFailure: function(err, before, draft) {
		var self = this;
		err = normalizeError(err);
		if (err.code === CODE_REVISION_CONFLICT) {
			this.busy = true;
			this.activity = 'conflict';
			this.conflict = null;
			this.draw();
			return callBasic('get_basic', []).then(function(fresh) {
				self.store = fresh;
				self.conflict = { latestReady: true, error: null };
			}, function(freshErr) {
				self.conflict = {
					latestReady: false,
					error: uiError(freshErr, '读取最新配置失败', CONFIG_LOG_HINT)
				};
			}).then(function() {
				self.busy = false;
				self.activity = '';
				self.draw();
			});
		}

		this.busy = false;
		this.activity = '';
		this.saveError = {
			title: '保存失败',
			message: err.message,
			hint: '当前输入已保留，请根据提示修改后重试；如持续失败，可查看“状态 → 系统日志”。'
		};
		this.conflict = null;
		this.draw();
		return Promise.resolve();
	},

	reloadLatest: function() {
		if (this.busy || !this.conflict || !this.conflict.latestReady)
			return;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draw();
	},

	retryLatest: function() {
		if (this.busy || !this.conflict)
			return;
		var self = this;
		this.busy = true;
		this.activity = 'conflict';
		this.draw();
		return callBasic('get_basic', []).then(function(fresh) {
			self.store = fresh;
			self.conflict = { latestReady: true, error: null };
		}, function(err) {
			self.conflict = {
				latestReady: false,
				error: uiError(err, '读取最新配置失败', CONFIG_LOG_HINT)
			};
		}).then(function() {
			self.busy = false;
			self.activity = '';
			self.draw();
		});
	},

	requestOverwrite: function() {
		if (this.busy || !hasWritePermission() || !this.conflict || !this.conflict.latestReady || !this.store)
			return;
		var self = this;
		return this.confirmDialog({
			title: '覆盖最新配置？',
			messages: [
				'保存时配置版本已变化。覆盖会以最新配置版本为基础，提交当前表单中的基础设置。',
				'当前输入将被保存，最新配置中的其它字段由 manager 保留。确认后仍可能再次遇到版本冲突。'
			],
			confirmLabel: '覆盖并重试',
			danger: true
		}).then(function(confirmed) {
			if (confirmed)
				return self.performOverwrite();
		});
	},

	performOverwrite: function() {
		if (this.busy || !hasWritePermission() || !this.conflict || !this.conflict.latestReady ||
			!this.store || !this.captureInput)
			return Promise.resolve();
		this.draft = this.readDraftIfAny();
		var errors = this.validateDraft(this.draft);
		if (Object.keys(errors).length) {
			this.errors = errors;
			this.touched = { listen: true, username: true, password: true };
			this.showValidationSummary = true;
			this.updateFormState();
			this.focusFirstError();
			return Promise.resolve();
		}
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		return this.submitSave(this.draft);
	},

	requestStop: function() {
		if (this.busy || !hasWritePermission() || !this.serviceKnown ||
			(!this.serviceRunning && !this.serviceActive))
			return;
		var self = this;
		var messages = [
			'停止服务会关闭独立 Web、MCP 与捕获，并清理相关网络规则。',
			'预计需要等待后台实例与残留退出，期间页面会显示停止进度。'
		];
		if (this.isDirty())
			messages.push('当前有未保存的修改，继续停止会丢弃这些修改。');
		return this.confirmDialog({
			title: '停止服务？',
			messages: messages,
			confirmLabel: '停止服务',
			danger: true
		}).then(function(confirmed) {
			if (confirmed)
				return self.stopService();
		});
	},

	stopService: function() {
		if (this.busy || !hasWritePermission() || !this.serviceKnown ||
			(!this.serviceRunning && !this.serviceActive))
			return Promise.resolve();
		var self = this;
		if (this.captureInput) {
			var current = this.readDraftIfAny();
			this.draft = draftDiffersFromStore(current, this.store) ? current : null;
		}
		this.busy = true;
		this.activity = 'stop';
		this.startPending = false;
		this.restartStage = '';
		this.serviceError = null;
		this.draw();
		return callService('service_stop', []).then(function() {
			return self.waitForServiceStop(SERVICE_CONTROL_ATTEMPTS);
		}).then(function() {
			return self.finishStop();
		}, function(err) {
			return self.recoverServiceFailure('stop', err, '');
		});
	},

	startService: function() {
		if (this.busy || !hasWritePermission() || !this.serviceKnown || this.serviceRunning)
			return Promise.resolve();
		var self = this;
		this.busy = true;
		this.activity = 'start';
		this.startPending = false;
		this.restartStage = '';
		this.serviceError = null;
		this.configError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.store = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.draw();
		return callService('service_start', []).then(function(result) {
			if (result.pending) {
				self.startPending = true;
				self.draw();
			}
			return self.waitForService(result.pending ? SERVICE_CONTROL_ATTEMPTS : SERVICE_READY_ATTEMPTS);
		}).then(function(basic) {
			return self.finishStart(basic);
		}, function(err) {
			return self.recoverServiceFailure('start', err, '');
		});
	},

	requestRestart: function() {
		if (this.busy || !hasWritePermission() || !this.serviceKnown || !this.serviceRunning ||
			this.isDirty() || this.conflict)
			return;
		var self = this;
		var messages = [
			'重启会先停止服务并等待后台实例完全退出，再启动服务；期间独立 Web、MCP 与捕获会中断。',
			'重启后会重新读取配置，现有独立 Web 会话也将失效。'
		];
		if (this.store && this.store.web_status && this.store.web_status.restart_required)
			messages.push('已保存的 Web 监听地址将在重启后生效。');
		return this.confirmDialog({
			title: '重启服务？',
			messages: messages,
			confirmLabel: '立即重启',
			danger: true
		}).then(function(confirmed) {
			if (confirmed)
				return self.restartService();
		});
	},

	restartService: function() {
		if (this.busy || !hasWritePermission() || !this.serviceKnown || !this.serviceRunning ||
			this.isDirty() || this.conflict)
			return Promise.resolve();
		var self = this;
		this.busy = true;
		this.activity = 'restart';
		this.restartStage = 'stop';
		this.startPending = false;
		this.serviceError = null;
		this.draw();
		return callService('service_stop', []).then(function() {
			return self.waitForServiceStop(SERVICE_CONTROL_ATTEMPTS);
		}).then(function() {
			return self.startRestartPhase(SERVICE_READY_ATTEMPTS);
		}, function(err) {
			return self.recoverServiceFailure('restart', err, 'stop');
		});
	},

	startRestartPhase: function(readyAttempts) {
		var self = this;
		this.restartStage = 'start';
		this.startPending = false;
		this.draw();
		return callService('service_start', []).then(function(result) {
			if (result.pending) {
				self.startPending = true;
				self.draw();
			}
			return self.waitForService(result.pending ? SERVICE_CONTROL_ATTEMPTS : readyAttempts);
		}).then(function(basic) {
			return self.finishRestart(basic);
		}, function(err) {
			return self.recoverServiceFailure('restart', err, 'start');
		});
	},

	recoverServiceFailure: function(kind, err, stage) {
		var self = this;
		err = normalizeError(err);
		return callService('service_status', []).then(function(status) {
			ensureServiceStatus(status);
			self.service = status;
			self.serviceKnown = true;
			self.serviceRunning = status.running;
			self.serviceActive = status.active;
			if (kind === 'stop') {
				if (!status.running && !status.active)
					return self.finishStop();
				return self.showServiceFailure(kind, err, status);
			}
			if (kind === 'restart') {
				if (stage === 'start') {
					if (status.running)
						return self.completeRestartAfterSync();
					return self.showServiceFailure(kind, err, status);
				}
				if (!status.running && !status.active) {
					self.busy = true;
					self.activity = 'restart';
					self.restartStage = 'start';
					return self.startRestartPhase(SERVICE_READY_ATTEMPTS);
				}
				return self.showServiceFailure(kind, err, status);
			}
			if (status.running)
				return self.completeStartAfterSync();
			return self.showServiceFailure(kind, err, status);
		}).catch(function(syncErr) {
			return self.failUnknown(err, syncErr);
		});
	},

	completeStartAfterSync: function() {
		var self = this;
		return this.waitForBasic(SERVICE_READY_ATTEMPTS).then(function(basic) {
			return self.finishStart(basic);
		}, function(err) {
			return self.finishRunningWithoutConfig(err);
		});
	},

	completeRestartAfterSync: function() {
		var self = this;
		return this.waitForBasic(SERVICE_READY_ATTEMPTS).then(function(basic) {
			return self.finishRestart(basic);
		}, function(err) {
			return self.finishRunningWithoutConfig(err);
		});
	},

	failUnknown: function(err, syncErr) {
		err = normalizeError(err);
		syncErr = normalizeError(syncErr);
		this.service = null;
		this.serviceKnown = false;
		this.serviceRunning = false;
		this.serviceActive = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		this.configError = null;
		this.serviceError = {
			title: '无法确认服务状态',
			message: '服务操作失败：' + (err.message || '操作失败') +
				'；重新读取服务状态也失败：' + (syncErr.message || '状态读取失败') +
				'。当前服务状态未知，请重试读取。',
			hint: SERVICE_LOG_HINT
		};
		this.draw();
		return Promise.resolve();
	},

	showServiceFailure: function(kind, err, status) {
		this.service = status;
		this.serviceKnown = true;
		this.serviceRunning = status.running;
		this.serviceActive = status.active;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		if (!status.running) {
			this.store = null;
			this.draft = null;
			this.errors = {};
			this.touched = {};
			this.saveError = null;
			this.saveOutcome = null;
			this.conflict = null;
			this.showValidationSummary = false;
			this.configError = null;
		}
		this.serviceError = {
			title: serviceFailureTitle(kind),
			message: err.message || '服务操作失败',
			hint: SERVICE_LOG_HINT
		};
		this.draw();
		return Promise.resolve();
	},

	finishStart: function(basic) {
		this.serviceKnown = true;
		this.serviceRunning = true;
		this.serviceActive = true;
		this.store = basic;
		this.configError = null;
		this.serviceError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		this.draw();
		notify('info', '服务已启动');
		return basic;
	},

	finishRestart: function(basic) {
		this.serviceKnown = true;
		this.serviceRunning = true;
		this.serviceActive = true;
		this.store = basic;
		this.configError = null;
		this.serviceError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		this.draw();
		notify('info', '服务已重启');
		return basic;
	},

	finishStop: function() {
		this.service = { running: false, active: false };
		this.serviceKnown = true;
		this.serviceRunning = false;
		this.serviceActive = false;
		this.store = null;
		this.configError = null;
		this.serviceError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		this.draw();
		notify('info', '服务已停止');
		return Promise.resolve();
	},

	finishRunningWithoutConfig: function(err) {
		this.serviceKnown = true;
		this.serviceRunning = true;
		this.serviceActive = true;
		this.store = null;
		this.configError = uiError(err, '基础设置读取失败', CONFIG_LOG_HINT);
		this.serviceError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.busy = false;
		this.activity = '';
		this.startPending = false;
		this.restartStage = '';
		this.draw();
		return Promise.resolve();
	},

	requestRefresh: function() {
		if (this.busy)
			return;
		var self = this;
		if (!this.isDirty())
			return this.refreshState({ announce: true });
		return this.confirmDialog({
			title: '刷新状态？',
			messages: [
				'刷新会重新读取服务状态与基础设置，并丢弃当前未保存的修改。',
				'取消不会发送请求，也不会丢弃当前输入。'
			],
			confirmLabel: '丢弃修改并刷新',
			danger: true
		}).then(function(confirmed) {
			if (confirmed)
				return self.refreshState({ announce: true });
		});
	},

	refreshState: function(options) {
		var self = this;
		if (this.busy)
			return Promise.resolve();
		options = options || {};
		this.busy = true;
		this.activity = 'refresh';
		this.serviceError = null;
		this.configError = null;
		this.saveError = null;
		this.saveOutcome = null;
		this.conflict = null;
		this.draft = null;
		this.errors = {};
		this.touched = {};
		this.showValidationSummary = false;
		this.draw();
		return fetchPageData().then(function(data) {
			self.applyLoadedData(data);
			self.draw();
			if (options.announce && !data.serviceError && !data.configError)
				notify('info', '状态已刷新');
			return data;
		}, function(err) {
			self.applyLoadedData({
				service: null,
				basic: null,
				serviceError: uiError(err, '读取服务状态失败', SERVICE_LOG_HINT)
			});
			self.draw();
		});
	},

	confirmDialog: function(options) {
		return new Promise(function(resolve) {
			var children = [];
			(options.messages || []).forEach(function(message) {
				children.push(E('p', {}, [ message ]));
			});
			children.push(E('div', { 'class': 'button-row' }, [
				E('button', {
					type: 'button',
					'class': 'btn cbi-button',
					click: function() {
						ui.hideModal();
						resolve(false);
					}
				}, [ '取消' ]),
				E('button', {
					type: 'button',
					'class': 'btn cbi-button ' + (options.danger ? 'cbi-button-negative' : 'cbi-button-action'),
					click: function() {
						ui.hideModal();
						resolve(true);
					}
				}, [ options.confirmLabel || '确认' ])
			]));
			ui.showModal(options.title || '确认', children);
		});
	},

	waitForService: function(attempts, deadline) {
		var self = this;
		if (deadline === undefined)
			deadline = Date.now() + attempts * SERVICE_READY_POLL_MS;
		function timeout(err) {
			return makeError('service_not_ready', '等待服务就绪超时：' + err.message);
		}
		function retry(err) {
			err = normalizeError(err);
			if (attempts <= 0 || Date.now() >= deadline)
				return Promise.reject(timeout(err));
			return delay(SERVICE_READY_POLL_MS).then(function() {
				if (Date.now() >= deadline)
					return Promise.reject(timeout(err));
				return self.waitForService(attempts - 1, deadline);
			});
		}
		return callService('service_status', []).then(function(status) {
			ensureServiceStatus(status);
			if (!status.running)
				return retry(makeError('service_not_ready', '服务尚未运行'));
			return callBasic('get_basic', []).catch(retry);
		}, retry);
	},

	waitForBasic: function(attempts, deadline) {
		var self = this;
		if (deadline === undefined)
			deadline = Date.now() + attempts * SERVICE_READY_POLL_MS;
		return callBasic('get_basic', []).catch(function(err) {
			err = normalizeError(err);
			if (attempts <= 0 || Date.now() >= deadline)
				throw err;
			return delay(SERVICE_READY_POLL_MS).then(function() {
				if (Date.now() >= deadline)
					throw err;
				return self.waitForBasic(attempts - 1, deadline);
			});
		});
	},

	waitForServiceStop: function(attempts, deadline) {
		var self = this;
		if (deadline === undefined)
			deadline = Date.now() + attempts * SERVICE_READY_POLL_MS;
		function timeout(err) {
			return makeError('service_not_stopped', '等待服务停止超时：' + err.message);
		}
		function retry(err) {
			err = normalizeError(err);
			if (attempts <= 0 || Date.now() >= deadline)
				return Promise.reject(timeout(err));
			return delay(SERVICE_READY_POLL_MS).then(function() {
				if (Date.now() >= deadline)
					return Promise.reject(timeout(err));
				return self.waitForServiceStop(attempts - 1, deadline);
			});
		}
		return callService('service_status', []).then(function(status) {
			ensureServiceStatus(status);
			if (status.running === false && status.active === false)
				return status;
			return retry(makeError('service_not_stopped', '服务尚未完全停止'));
		}, retry);
	}
});
