// 独立 Web 控制台与精简 LuCI 的静态检查和行为测试（纯 Node ESM，无第三方依赖）。
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
	createDocument,
	createTimers,
	textOf,
	walkElements,
	dispatch,
	dispatchDocument,
	click
} from './test-ui-dom.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const RPCD = 'root/usr/libexec/rpcd/luci-capture-proxy';
const ACL = 'root/usr/share/rpcd/acl.d/luci-capture-proxy.json';
const MENU = 'root/usr/share/luci/menu.d/luci-capture-proxy.json';
const INIT = 'root/etc/init.d/capture-proxy';
const VIEW_DIR = 'root/www/luci-static/resources/view/capture-proxy';
const BASIC = VIEW_DIR + '/basic.js';
const WEB_DIR = 'internal/web/assets';

const OLD_LUCI_VIEWS = [ 'common', 'overview', 'devices', 'flows', 'upstreams', 'plugins', 'settings', 'diagnose' ];
const BUSINESS_METHODS = [
	'status', 'get_config', 'apply_config', 'list_flows', 'flow_stats', 'get_flow', 'get_flow_content',
	'clear_flows', 'ca_cert', 'diagnose', 'test_upstream', 'preview_request_rules', 'list_clients'
];

let passed = 0;
let failed = 0;

async function test(name, fn) {
	try {
		await fn();
		passed++;
		console.log('ok - ' + name);
	} catch (err) {
		failed++;
		console.error('not ok - ' + name, err);
	}
}

function read(file) {
	return fs.readFileSync(path.join(ROOT, file), 'utf8');
}

const FLOW_DEFAULT_LIMIT = Number(/var DEFAULT_LIMIT = (\d+);/.exec(read(WEB_DIR + '/views/flows.js'))[1]);

function listAssetJs() {
	const out = [];
	function walk(dir) {
		fs.readdirSync(dir, { withFileTypes: true }).forEach(function(entry) {
			const full = path.join(dir, entry.name);
			if (entry.isDirectory())
				walk(full);
			else if (entry.name.endsWith('.js'))
				out.push(path.relative(ROOT, full).split(path.sep).join('/'));
		});
	}
	walk(path.join(ROOT, WEB_DIR));
	return out.sort();
}

function flush() {
	return new Promise(function(resolve) { setImmediate(resolve); });
}

async function settle(rounds) {
	for (let i = 0; i < (rounds || 2); i++)
		await flush();
}

// ---------- Go 结构体与静态解析 ----------

function goStructJSONFields(source, name) {
	const match = new RegExp('type\\s+' + name + '\\s+struct\\s*\\{([\\s\\S]*?)\\n\\}').exec(source);
	assert.ok(match, 'Go 源码缺少结构体 ' + name);
	return Array.from(match[1].matchAll(/json:"([^",]+)/g)).map(function(item) { return item[1]; });
}

function goStructJSONKeys(source, name) {
	return goStructJSONFields(source, name).sort();
}

function rpcStatusForCode(code) {
	switch (code) {
		case 'revision_conflict':
		case 'risk_acknowledgement_required':
			return 409;
		case 'bad_request':
		case 'invalid_config':
		case 'method_not_found':
			return 400;
		case 'not_found':
			return 404;
		case 'not_ready':
			return 503;
		case 'upstream_test_failed':
			return 502;
		default:
			return 500;
	}
}

// ---------- 独立 Web 运行时测试环境 ----------

function makeWindow(options) {
	const location = {
		hostname: options.hostname === undefined ? '192.168.1.1' : options.hostname,
		hash: options.hash || '',
		reload: function() { location.reloadCount = (location.reloadCount || 0) + 1; }
	};
	const history = {
		replaceState: function(_state, _title, url) {
			if (typeof(url) === 'string' && url.charAt(0) === '#')
				location.hash = url;
		}
	};
	const listeners = new Map();
	return {
		location: location,
		history: history,
		addEventListener: function(type, listener) {
			const list = listeners.get(type) || [];
			list.push(listener);
			listeners.set(type, list);
		},
		dispatch: function(type, event) {
			for (const listener of listeners.get(type) || [])
				listener(event);
		},
		removeEventListener: function() {},
		scrollTo: function() {}
	};
}

function createTestCrypto() {
	return {
		getRandomValues: function(bytes) {
			for (let i = 0; i < bytes.length; i++)
				bytes[i] = 0xab;
			return bytes;
		}
	};
}

function createWebEnv(options) {
	options = options || {};
	const document = createDocument();
	const timers = createTimers();
	const window = makeWindow(options);
	if (options.seed)
		window.CaptureProxy = options.seed;
	const crypto = options.crypto || createTestCrypto();
	const fetchCalls = [];
	const respond = options.respond || function(record) {
		return Promise.reject(new Error('未配置 fetch mock: ' + record.url));
	};
	const fetch = function(url, init) {
		const record = { url: url, init: init || {} };
		if (record.init.body !== undefined)
			record.body = JSON.parse(record.init.body);
		fetchCalls.push(record);
		return respond(record);
	};
	new Function('window', 'document', 'fetch', 'setTimeout', 'clearTimeout', read(WEB_DIR + '/runtime.js'))(
		window, document, fetch, timers.setTimeout, timers.clearTimeout
	);
	return {
		window: window,
		CP: window.CaptureProxy,
		document: document,
		timers: timers,
		fetchCalls: fetchCalls,
		crypto: crypto
	};
}

function loadCommon(env) {
	new Function('window', 'document', 'setTimeout', 'clearTimeout', 'Blob', 'URL', 'crypto', read(WEB_DIR + '/views/common.js'))(
		env.window, env.document, env.timers.setTimeout, env.timers.clearTimeout,
		globalThis.Blob, globalThis.URL, env.crypto
	);
	return env.CP.common;
}

function loadView(env, name) {
	new Function('window', 'document', 'setTimeout', 'clearTimeout', 'Blob', 'URL', 'crypto', read(WEB_DIR + '/views/' + name + '.js'))(
		env.window, env.document, env.timers.setTimeout, env.timers.clearTimeout,
		globalThis.Blob, globalThis.URL, env.crypto
	);
}

function loadApp(env) {
	new Function('window', 'document', read(WEB_DIR + '/app.js'))(env.window, env.document);
}

function createViewEnv(options) {
	options = options || {};
	const env = createWebEnv(options);
	loadCommon(env);
	if (options.view)
		loadView(env, options.view);
	return env;
}

function makeView(env, name) {
	const definition = env.CP.views.get(name);
	assert.ok(definition, '视图未注册: ' + name);
	return Object.create(definition);
}

function createHeaders(values) {
	const map = new Map();
	Object.keys(values || {}).forEach(function(key) {
		map.set(key.toLowerCase(), String(values[key]));
	});
	return {
		get: function(name) {
			const key = String(name).toLowerCase();
			return map.has(key) ? map.get(key) : null;
		}
	};
}

function rawResponse(status, text, headers) {
	return {
		ok: status >= 200 && status < 300,
		status: status,
		headers: createHeaders(headers),
		text: function() { return Promise.resolve(text); }
	};
}

function jsonResponse(status, payload, headers) {
	return rawResponse(status, typeof(payload) === 'string' ? payload : JSON.stringify(payload), headers);
}

function isResponse(value) {
	return !!value && typeof(value) === 'object' &&
		typeof(value.text) === 'function' && typeof(value.ok) === 'boolean';
}

function rpcRespond(handlers) {
	return function(record) {
		if (record.url !== '/api/rpc')
			return Promise.reject(new Error('未预期的请求: ' + record.url));
		const body = record.body || {};
		const handler = handlers[body.method];
		if (!handler)
			return Promise.reject(new Error('未预期的 RPC 方法: ' + body.method));
		return Promise.resolve().then(function() {
			return handler(body.params || {}, record);
		}).then(function(out) {
			if (isResponse(out))
				return out;
			if (out && typeof(out) === 'object' && out.error)
				return jsonResponse(rpcStatusForCode(out.error.code), out);
			return jsonResponse(200, out);
		});
	};
}

function rpcCalls(env, method) {
	return env.fetchCalls.filter(function(record) {
		return record.url === '/api/rpc' && record.body && record.body.method === method;
	});
}

function recordNotifications(env) {
	const notifications = [];
	env.CP.runtime.notify = function(type, message) {
		notifications.push({ type: type, message: message });
	};
	return notifications;
}

function stubModal(env, answer) {
	const modals = [];
	env.CP.runtime.modal = function(options) {
		modals.push(options);
		const value = typeof(answer) === 'function' ? answer(options) : answer;
		return Promise.resolve(value);
	};
	return modals;
}

// ---------- 独立 Web DOM 查询助手 ----------

function allElements(root) {
	const out = [];
	walkElements(root, function(el) { out.push(el); });
	return out;
}

function findElement(root, predicate) {
	return allElements(root).find(predicate) || null;
}

function findElements(root, predicate) {
	return allElements(root).filter(predicate);
}

function findButtonByText(root, text) {
	return findElement(root, function(el) {
		return el.localName === 'button' && textOf(el).trim() === text;
	});
}

function findRowByText(root, text) {
	return findElement(root, function(el) {
		return el.localName === 'tr' && textOf(el).indexOf(text) >= 0;
	});
}

function findDetailButtons(root) {
	return findElements(root, function(el) {
		return el.localName === 'button' && textOf(el).trim() === '详情';
	});
}

// ---------- LuCI 基础设置页 mock ----------

function luciAppend(node, children) {
	if (children === undefined || children === null)
		return;
	const list = Array.isArray(children) ? children : [ children ];
	list.forEach(function(child) {
		if (Array.isArray(child)) {
			luciAppend(node, child);
			return;
		}
		if (child === null || child === undefined || child === false || child === true)
			return;
		if (typeof(child) === 'object' && child.tag)
			node.children.push(child);
		else
			node.children.push(String(child));
	});
}

function luciE(tag, attrs, children) {
	if (Array.isArray(attrs) || attrs === null || typeof(attrs) !== 'object') {
		children = attrs;
		attrs = {};
	}
	attrs = attrs || {};
	const node = {
		tag: tag,
		attrs: attrs,
		children: [],
		value: Object.prototype.hasOwnProperty.call(attrs, 'value') && attrs.value !== undefined && attrs.value !== null
			? String(attrs.value)
			: '',
		checked: attrs.checked === 'checked',
		disabled: !!attrs.disabled,
		listeners: {},
		focus: function() {
			node.focused = true;
		},
		setAttribute: function(name, value) {
			if (value === null || value === undefined)
				delete attrs[name];
			else
				attrs[name] = String(value);
		},
		removeAttribute: function(name) {
			delete attrs[name];
		},
		addEventListener: function(type, listener) {
			node.listeners[type] = listener;
		},
		appendChild: function(child) {
			node.children.push(child);
			return child;
		}
	};
	luciAppend(node, children);
	return node;
}

function luciDomContent(root, children) {
	if (!root)
		return;
	root.children = [];
	luciAppend(root, children);
}

function luciTextOf(node) {
	if (node === null || node === undefined)
		return '';
	if (typeof(node) === 'string')
		return node;
	if (Array.isArray(node))
		return node.map(luciTextOf).join('');
	if (typeof(node) === 'object')
		return (node.children || []).map(luciTextOf).join('');
	return String(node);
}

function luciWalk(node, callback) {
	if (!node)
		return;
	if (Array.isArray(node)) {
		node.forEach(function(item) { luciWalk(item, callback); });
		return;
	}
	if (typeof(node) === 'object') {
		if (node.tag)
			callback(node);
		luciWalk(node.children, callback);
	}
}

function luciFindAll(root, predicate) {
	const out = [];
	luciWalk(root, function(node) {
		if (predicate(node))
			out.push(node);
	});
	return out;
}

function createBasicEnv(options) {
	options = options || {};
	const notifications = [];
	const calls = [];
	const reloads = [];
	const modals = [];
	const modalState = { opened: 0, closed: 0 };
	const respond = Object.assign({
		service_status: function() { return { result: { running: true, active: true } }; }
	}, options.respond || {});
	const window = {
		location: {
			hostname: options.hostname === undefined ? '192.168.1.1' : options.hostname,
			reload: function() { reloads.push(1); }
		},
		listeners: {},
		addEventListener: function(type, listener) {
			(window.listeners[type] = window.listeners[type] || []).push(listener);
		}
	};
	const ui = {
		addNotification: function(title, content, timeout, ...classes) {
			notifications.push({ title: title, text: luciTextOf(content), timeout: timeout, type: classes[0] });
		},
		showModal: function(title, content) {
			modalState.opened++;
			modals.push({ title: title, content: content });
		},
		hideModal: function() {
			modalState.closed++;
		}
	};
	const rpc = {
		declare: function(declareOptions) {
			return function() {
				const args = Array.prototype.slice.call(arguments);
				calls.push({ method: declareOptions.method, args: args, options: declareOptions });
				const handler = respond[declareOptions.method];
				if (!handler)
					return Promise.reject(new Error('未预期的 RPC: ' + declareOptions.method));
				return Promise.resolve().then(function() {
					return handler.apply(null, args);
				});
			};
		}
	};
	const dom = { content: luciDomContent };
	const view = {
		extend: function(properties) {
			return properties;
		}
	};
	const L = { hasViewPermission: () => !options.readOnly, env: {} };
	const View = new Function('view', 'rpc', 'ui', 'dom', 'E', 'window', 'L', read(BASIC))(
		view, rpc, ui, dom, luciE, window, L
	);
	return {
		View: View,
		L: L,
		notifications: notifications,
		calls: calls,
		reloads: reloads,
		window: window,
		modals: modals,
		modalState: modalState
	};
}

function basicFixture(overrides) {
	const base = {
		revision: 1,
		capture_enabled: true,
		web: { listen: ':9876', username: 'admin', password_set: true },
		web_status: {
			running: true,
			listen: ':9876',
			bound_listen: '0.0.0.0:9876',
			last_error: '',
			restart_required: false
		}
	};
	if (!overrides)
		return base;
	return Object.assign(base, overrides);
}

async function renderBasic(env) {
	const instance = Object.create(env.View);
	const loaded = await instance.load();
	instance.render(loaded);
	return { instance: instance, loaded: loaded };
}

function basicButton(root, text) {
	return luciFindAll(root, function(node) {
		return node.tag === 'button' && luciTextOf(node).trim() === text;
	})[0];
}

function basicByClass(root, name) {
	return luciFindAll(root, function(node) {
		return node.attrs && (' ' + String(node.attrs.class || '') + ' ').indexOf(' ' + name + ' ') >= 0;
	});
}

function modalButton(env, text) {
	const modal = env.modals[env.modals.length - 1];
	assert.ok(modal, '应存在模态框');
	const button = basicButton(modal.content, text);
	assert.ok(button, '模态框缺少按钮：' + text);
	return button;
}

function setBasicField(instance, name, value) {
	const input = instance[name + 'Input'];
	assert.ok(input, '缺少字段输入：' + name);
	input.value = value;
	assert.equal(typeof(input.listeners.input), 'function', name + ' 应监听 input 事件');
	input.listeners.input();
	return input;
}

function blurBasicField(instance, name) {
	const input = instance[name + 'Input'];
	assert.ok(input, '缺少字段输入：' + name);
	assert.equal(typeof(input.listeners.blur), 'function', name + ' 应监听 blur 事件');
	input.listeners.blur();
}

function setBasicCapture(instance, checked) {
	const input = instance.captureInput;
	assert.ok(input, '缺少捕获开关');
	input.checked = checked;
	assert.equal(typeof(input.listeners.change), 'function', '捕获开关应监听 change 事件');
	input.listeners.change();
}

function basicFieldError(root, name) {
	const node = luciFindAll(root, function(item) {
		return item.attrs && item.attrs.id === 'cp-basic-' + name + '-error';
	})[0];
	assert.ok(node, '缺少字段错误容器：' + name);
	return luciTextOf(node).trim();
}

function deferred() {
	let resolve;
	let reject;
	const promise = new Promise(function(res, rej) {
		resolve = res;
		reject = rej;
	});
	return { promise: promise, resolve: resolve, reject: reject };
}

async function waitFor(condition, timeoutMs) {
	const deadline = Date.now() + (timeoutMs || 4000);
	while (Date.now() < deadline) {
		if (condition())
			return;
		await new Promise(function(resolve) { setTimeout(resolve, 10); });
	}
	assert.fail('等待界面状态超时');
}

// ========== 静态检查 ==========

await test('rpcd 仅暴露基础设置与服务启停，参数 schema 与 manager 一致', function() {
	assert.equal(execFileSync('sh', [ '-n', RPCD ], { cwd: ROOT, encoding: 'utf8' }), '');
	assert.equal(execFileSync('sh', [ '-n', INIT ], { cwd: ROOT, encoding: 'utf8' }), '');
	assert.equal(execFileSync('sh', [ '-n', 'packaging/postinst' ], { cwd: ROOT, encoding: 'utf8' }), '');
	const list = JSON.parse(execFileSync('sh', [ RPCD, 'list' ], { cwd: ROOT, encoding: 'utf8' }));
	assert.deepEqual(Object.keys(list).sort(),
		[ 'apply_basic', 'get_basic', 'service_start', 'service_status', 'service_stop' ]);
	assert.match(read(RPCD), /get_basic\|apply_basic\)\s+exec "\$PROG" rpc --rpcd "\$method"/, '基础设置必须走 rpcd 参数适配');
	assert.equal((read(RPCD).match(/exec "\$PROG"/g) || []).length, 1,
		'只有基础设置方法可以启动 Go 进程');
	assert.match(read(RPCD),
		/read_service_state\(\)[\s\S]*?ubus -t "\$STATE_QUERY_TIMEOUT_SECONDS" call service list/,
		'服务状态必须直接查询 procd 实例，避免停止期间等待 init 锁');
	assert.equal(/\$INIT" running/.test(read(RPCD)), false,
		'服务状态不得执行 init 脚本或在停止期间等待 procd 锁');
	const rpcdSource = read(RPCD);
	assert.match(rpcdSource, /"running":true,"active":true/,
		'服务状态必须同时报告 manager 运行状态');
	assert.match(rpcdSource, /"running":false,"active":true/,
		'服务状态必须报告残留 guard 清理状态');
	assert.match(rpcdSource, /"stopping":true/, '停止服务必须异步返回');
	assert.match(rpcdSource, /"pending":true/, '残留实例清理后的启动必须异步返回');
	assert.equal(/\bif "\$INIT" stop\b/.test(rpcdSource), false,
		'rpcd 插件不得同步等待可能超过执行时限的停止操作');
	assert.match(rpcdSource, /\( "\$INIT" stop[^\n]*\) >\/dev\/null 2>&1 <\/dev\/null &/,
		'后台停止必须关闭继承的 rpcd 管道');
	assert.deepEqual(Object.keys(list.get_basic || {}), [], 'get_basic 必须无参数');

	const rpcdApplyKeys = Object.keys(list.apply_basic).sort();
	assert.deepEqual(rpcdApplyKeys, [ 'capture_enabled', 'expected_revision', 'web' ]);
	const rpcdWeb = list.apply_basic.web || {};
	assert.deepEqual(Object.keys(rpcdWeb).sort(), [ 'listen', 'password', 'username' ]);

	const basicGo = read('internal/manager/basic.go');
	assert.deepEqual(goStructJSONKeys(basicGo, 'applyBasicParams'), rpcdApplyKeys,
		'apply_basic 参数名应与 manager 结构体一致');
	assert.deepEqual(goStructJSONKeys(basicGo, 'applyBasicWebParams'), Object.keys(rpcdWeb).sort(),
		'apply_basic.web 参数名应与 manager 结构体一致');

	const rpcGo = read('internal/manager/rpc.go');
	assert.match(rpcGo, /case "get_basic":[\s\S]{0,240}?decodeParams\(request\.Params, &struct\{\}\{\}\)/,
		'manager get_basic 必须解码空参数');
	assert.match(rpcGo, /case "apply_basic":[\s\S]{0,240}?var params applyBasicParams/,
		'manager apply_basic 必须使用 applyBasicParams');
});

await test('rpcd 调用拒绝全部旧业务方法', function() {
	for (const method of [ ...BUSINESS_METHODS, '', 'get_basic apply_basic' ]) {
		const output = execFileSync('sh', [ RPCD, 'call', method ], { cwd: ROOT, encoding: 'utf8' });
		const parsed = JSON.parse(output);
		assert.equal(parsed.error && parsed.error.code, 'method_not_found', method + ' 应被 rpcd 白名单拒绝');
	}
	const unknown = JSON.parse(execFileSync('sh', [ RPCD, 'call', 'not_a_method' ], { cwd: ROOT, encoding: 'utf8' }));
	assert.equal(unknown.error.code, 'method_not_found');
});

await test('rpcd 服务状态按实例条目存在性计算 active', function() {
	const rpcdSource = read(RPCD);
	const stateFunction = rpcdSource.match(/read_service_state\(\) \{[\s\S]*?\n\}/);
	assert.ok(stateFunction, '缺少 read_service_state');
	assert.equal(/instances\[\*\]\.running/.test(rpcdSource), false,
		'active 必须按实例条目是否存在计算，不能只看运行中的实例');
	assert.match(rpcdSource, /jsonfilter -e '@'/, '状态查询必须先验证 JSON 可解析');
	assert.match(rpcdSource, /if \[ -n "\$manager_entry" \] \|\| \[ -n "\$guard_entry" \]/,
		'active 必须由 manager/guard 实例条目是否存在决定');

	const script = [
		'SERVICE_NAME=capture-proxy',
		'STATE_QUERY_TIMEOUT_SECONDS=5',
		stateFunction[0],
		'jsonfilter() {',
		'  cat >/dev/null',
		'  case "$2" in',
		'    *"instances[\'manager\'].running"*) printf "%s" "${FAKE_MANAGER_RUNNING-}" ;;',
		'    *"instances[\'manager\']"*) printf "%s" "${FAKE_MANAGER_ENTRY-}" ;;',
		'    *"instances[\'guard\']"*) printf "%s" "${FAKE_GUARD_ENTRY-}" ;;',
		'    "@") return "${FAKE_JSONFILTER_RC-0}" ;;',
		'    *) return 1 ;;',
		'  esac',
		'}',
		'ubus() {',
		'  [ "${FAKE_UBUS_RC-0}" = 0 ] || return 1',
		'  printf "%s" "{}"',
		'}',
		'run_case() {',
		'  FAKE_MANAGER_ENTRY=$1',
		'  FAKE_GUARD_ENTRY=$2',
		'  FAKE_MANAGER_RUNNING=$3',
		'  FAKE_UBUS_RC=${4:-0}',
		'  FAKE_JSONFILTER_RC=${5:-0}',
		'  if read_service_state; then',
		'    echo "$STATE_RUNNING $STATE_ACTIVE"',
		'  else',
		'    echo fail',
		'  fi',
		'}',
		'run_case present present true 0 0',
		'run_case present present false 0 0',
		'run_case "" present "" 0 0',
		'run_case present "" false 0 0',
		'run_case present "" true 0 0',
		'run_case "" "" "" 0 0',
		'run_case present "" "" 0 0',
		'run_case present present false 1 0',
		'run_case present present false 0 126'
	].join('\n');
	const lines = execFileSync('sh', [ '-c', script ], { cwd: ROOT, encoding: 'utf8' }).trim().split(/\r?\n/);
	assert.deepEqual(lines, [
		'1 1',
		'0 1',
		'0 1',
		'0 1',
		'1 1',
		'0 0',
		'0 1',
		'fail',
		'fail'
	]);
});

await test('ACL 读写仅包含基础设置与服务启停', function() {
	const acl = JSON.parse(read(ACL));
	assert.deepEqual(Object.keys(acl), [ 'luci-capture-proxy' ]);
	const entry = acl['luci-capture-proxy'];
	assert.deepEqual(entry.read.ubus['luci-capture-proxy'].slice().sort(), [ 'get_basic', 'service_status' ]);
	assert.deepEqual(entry.write.ubus['luci-capture-proxy'].slice().sort(),
		[ 'apply_basic', 'service_start', 'service_stop' ]);
	const raw = read(ACL);
	BUSINESS_METHODS.forEach(function(method) {
		assert.equal(raw.indexOf('"' + method + '"') < 0, true, 'ACL 不应再包含旧业务方法 ' + method);
	});
});

await test('安装脚本不自动启动服务并移除既有开机自启', function() {
	const active = read('packaging/postinst').split('\n').filter(function(line) {
		return !/^\s*#/.test(line);
	}).join('\n');
	assert.equal(/\bdefault_postinst\b/.test(active), false,
		'不得调用会自动 enable/start 的 default_postinst');
	assert.match(active, /capture-proxy running/, '应先判断服务是否运行');
	assert.match(active, /capture-proxy stop/, '安装或升级后应停止旧服务');
	assert.match(active, /capture-proxy disable/, '安装或升级后应移除 rc.d 自启链接');
	assert.equal(/\bcapture-proxy\s+(enable|start|restart)\b/.test(active), false,
		'安装脚本不得启动或启用服务');
});

await test('LuCI 菜单只在服务下注册抓包代理入口', function() {
	const menu = JSON.parse(read(MENU));
	assert.deepEqual(Object.keys(menu), [ 'admin/services/capture-proxy' ]);
	const entry = menu['admin/services/capture-proxy'];
	assert.equal(entry.title, '抓包代理');
	assert.equal(entry.order, 60);
	assert.equal(entry.action.type, 'view');
	assert.equal(entry.action.path, 'capture-proxy/basic');
	assert.deepEqual(entry.depends, { acl: [ 'luci-capture-proxy' ] });
	Object.keys(menu).forEach(function(key) {
		assert.ok(key.indexOf('admin/services/') === 0, '菜单必须挂在 LuCI 现有服务节点下: ' + key);
	});
	assert.equal(menu['admin/capture-proxy'], undefined, '不得创建自定义顶层菜单');
	assert.equal(menu['admin/capture-proxy/basic'], undefined, '不得保留自定义层级');
	const viewPaths = Object.values(menu)
		.filter(function(item) { return item.action.type === 'view'; })
		.map(function(item) { return item.action.path; });
	assert.deepEqual(viewPaths, [ 'capture-proxy/basic' ]);
	OLD_LUCI_VIEWS.forEach(function(name) {
		assert.equal(viewPaths.indexOf('capture-proxy/' + name) < 0, true, '菜单不应再包含旧页面 ' + name);
	});
});

await test('旧 LuCI 功能视图已删除，basic.js 不依赖旧 common 或业务方法', function() {
	const dir = path.join(ROOT, VIEW_DIR);
	assert.deepEqual(fs.readdirSync(dir).filter(function(name) { return name.endsWith('.js'); }).sort(), [ 'basic.js' ]);
	OLD_LUCI_VIEWS.forEach(function(name) {
		assert.equal(fs.existsSync(path.join(dir, name + '.js')), false, name + '.js 应已移除');
	});
	const source = read(BASIC);
	[ 'require view', 'require rpc', 'require ui', 'require dom' ].forEach(function(line) {
		assert.ok(source.indexOf("'" + line + "'") >= 0, 'basic.js 缺少 ' + line);
	});
	assert.equal(/view\.capture-proxy\.common|capture-proxy\/common/.test(source), false,
		'basic.js 不得依赖旧的 view.capture-proxy.common');
	const methods = Array.from(source.matchAll(/method:\s*'([^']+)'/g)).map(function(match) { return match[1]; }).sort();
	assert.deepEqual(methods, [ 'apply_basic', 'get_basic', 'service_start', 'service_status', 'service_stop' ]);
	assert.equal(/get_config|apply_config/.test(source), false, '基础设置页不得调用 get_config/apply_config');
});

await test('build-ipk.sh 断言 basic.js 安装权限且不再断言旧视图', function() {
	const source = read('scripts/build-ipk.sh');
	const installed = './' + path.posix.join('www', 'luci-static', 'resources', 'view', 'capture-proxy', 'basic.js');
	assert.ok(source.indexOf('assert_mode "$DATA_LIST" ' + installed + ' -rw-r--r--') >= 0,
		'build-ipk.sh 应断言 basic.js 权限为 0644');
	OLD_LUCI_VIEWS.forEach(function(name) {
		assert.equal(source.indexOf('/capture-proxy/' + name + '.js') < 0, true,
			'build-ipk.sh 不应再引用旧视图 ' + name + '.js');
	});
});

await test('独立 Web HTML 资源路径与加载顺序正确且无内联脚本', function() {
	const html = read(WEB_DIR + '/index.html');
	const scriptTags = Array.from(html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi));
	scriptTags.forEach(function(tag) {
		assert.equal(tag[2].trim(), '', '脚本必须外链，不得内联');
		assert.match(tag[1], /\bsrc="[^"]+"/, '脚本缺少 src');
	});
	assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'HTML 不应含内联事件处理器');
	assert.equal(/javascript:/i.test(html), false, 'HTML 不应含 javascript: URL');

	const scriptSrcs = scriptTags.map(function(tag) {
		return /src="([^"]+)"/.exec(tag[1])[1];
	});
	const appSource = read(WEB_DIR + '/app.js');
	const routeStart = appSource.indexOf('var routes = [');
	const routeEnd = appSource.indexOf('];', routeStart);
	assert.ok(routeStart >= 0 && routeEnd > routeStart, 'app.js 路由列表解析失败');
	const routeNames = Array.from(appSource.slice(routeStart, routeEnd).matchAll(/name:\s*'([a-z0-9_-]+)'/g))
		.map(function(match) { return match[1]; });
	assert.equal(routeNames.length, 8);
	const expected = [ '/assets/runtime.js', '/assets/views/common.js' ]
		.concat(routeNames.map(function(name) { return '/assets/views/' + name + '.js'; }))
		.concat([ '/assets/app.js' ]);
	assert.deepEqual(scriptSrcs, expected, 'HTML 脚本顺序应为 runtime、common、全部视图、app');

	const styles = Array.from(html.matchAll(/<link\b([^>]*)>/gi)).map(function(match) {
		const href = /href="([^"]+)"/.exec(match[1]);
		return href ? href[1] : '';
	}).filter(Boolean);
	assert.deepEqual(styles, [ '/assets/app.css' ]);

	scriptSrcs.concat(styles).forEach(function(ref) {
		assert.ok(ref.indexOf('/assets/') === 0, '资源必须使用同源静态路径: ' + ref);
		assert.ok(fs.existsSync(path.join(ROOT, WEB_DIR, ref.slice('/assets/'.length))), '资源不存在: ' + ref);
	});
	routeNames.forEach(function(name) {
		const viewSource = read(WEB_DIR + '/views/' + name + '.js');
		assert.ok(viewSource.indexOf("CP.views.define('" + name + "'") >= 0, name + '.js 未注册对应视图');
	});
	assert.equal(html.indexOf('/luci-static') < 0, true, '独立 Web 不应引用 LuCI 静态资源');
	assert.ok(read('internal/web/assets.go').indexOf('//go:embed assets') >= 0, '静态资源应嵌入二进制');
});

await test('CSP 仅允许同源脚本且静态资源不使用 eval/innerHTML', function() {
	const routes = read('internal/web/routes.go');
	const cspMatch = /contentSecurityPolicy\s*=\s*"([^"]+)"/.exec(routes);
	assert.ok(cspMatch, '缺少 CSP 常量');
	const csp = {};
	cspMatch[1].split(';').map(function(part) { return part.trim(); }).filter(Boolean).forEach(function(part) {
		const tokens = part.split(/\s+/);
		csp[tokens[0]] = tokens.slice(1).join(' ');
	});
	assert.equal(csp['default-src'], "'self'");
	assert.equal(csp['script-src'], "'self'", '脚本必须仅允许同源外链');
	assert.equal(csp['frame-ancestors'], "'none'");
	assert.equal(csp['object-src'], "'none'");
	assert.equal(csp['base-uri'], "'none'");
	assert.equal(csp['connect-src'], "'self'");
	assert.equal(/unsafe-eval/.test(cspMatch[1]), false);
	assert.equal(/script-src[^;]*unsafe-inline/.test(cspMatch[1]), false);
	[ 'Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy' ].forEach(function(header) {
		assert.ok(routes.indexOf('w.Header().Set("' + header + '"') >= 0, '缺少安全响应头 ' + header);
	});
	assert.ok(routes.indexOf('"nosniff"') >= 0);
	assert.ok(routes.indexOf('"DENY"') >= 0);
	assert.ok(routes.indexOf('"no-referrer"') >= 0);

	listAssetJs().forEach(function(file) {
		const source = read(file);
		assert.equal(/\beval\s*\(/.test(source), false, file + ' 不应使用 eval');
		assert.equal(/new\s+Function\s*\(/.test(source), false, file + ' 不应使用 new Function');
		assert.equal(/\.innerHTML\b/.test(source), false, file + ' 不应写入 innerHTML');
	});
});

await test('独立 Web 运行时模态、通知与滚动样式类存在', function() {
	const css = read(WEB_DIR + '/app.css');
	[
		'cp-modal-open', 'cp-modal-overlay', 'cp-modal-dialog', 'cp-modal-title',
		'cp-modal-body', 'cp-modal-actions', 'cp-toasts', 'cp-toast'
	].forEach(function(name) {
		assert.ok(new RegExp('\\.' + name + '(?![\\w-])').test(css), 'app.css 缺少 .' + name);
	});
	assert.match(css, /\.cp-modal-actions\s*\{[^}]*justify-content:\s*flex-end/);
	assert.match(css, /\.cp-pre\s*\{[^}]*white-space:\s*pre-wrap/);
	assert.match(css, /\.cp-pre\s*\{[^}]*overflow:\s*auto/);
	assert.match(css, /\.cp-modal-body\s*\{[^}]*overflow:\s*auto/);
});

await test('独立 Web RPC_SPEC 保留业务方法并可由 manager 分发', function() {
	const source = read(WEB_DIR + '/views/common.js');
	const start = source.indexOf('var RPC_SPEC = {');
	const end = source.indexOf('\n};', start);
	assert.ok(start >= 0 && end > start, 'RPC_SPEC 解析失败');
	const block = source.slice(start, end);
	const specParams = {};
	Array.from(block.matchAll(/^\s*([a-z_]+):\s*\[([^\]]*)\]/gm)).forEach(function(match) {
		specParams[match[1]] = Array.from(match[2].matchAll(/'([^']+)'/g)).map(function(item) { return item[1]; });
	});
	const methods = Object.keys(specParams).sort();
	assert.deepEqual(methods, BUSINESS_METHODS.slice().sort());
	assert.equal(methods.indexOf('get_basic') < 0, true, '独立 Web RPC_SPEC 不应包含 get_basic');
	assert.equal(methods.indexOf('apply_basic') < 0, true, '独立 Web RPC_SPEC 不应包含 apply_basic');
	const rpcGo = read('internal/manager/rpc.go');
	const dispatch = rpcGo.slice(rpcGo.indexOf('func (m *Manager) dispatchRPC'));
	const cases = Array.from(dispatch.matchAll(/case ("[a-z_]+"(?:,\s*"[a-z_]+")*):/g))
		.flatMap(match => JSON.parse('[' + match[1] + ']'));
	BUSINESS_METHODS.forEach(function(method) {
		assert.ok(cases.indexOf(method) >= 0, 'manager 分发缺少业务方法 ' + method);
	});
	const schemas = {
		status: [],
		get_config: [],
		apply_config: goStructJSONFields(rpcGo, 'applyConfigParams'),
		list_flows: goStructJSONFields(read('internal/flow/flow.go'), 'Query'),
		flow_stats: goStructJSONFields(read('internal/flow/flow.go'), 'Query'),
		get_flow: goStructJSONFields(rpcGo, 'getFlowParams'),
		get_flow_content: goStructJSONFields(rpcGo, 'getFlowParams'),
		clear_flows: [],
		ca_cert: [],
		diagnose: goStructJSONFields(read('internal/manager/diagnose.go'), 'DiagnoseRequest'),
		test_upstream: goStructJSONFields(read('internal/manager/operations.go'), 'TestUpstreamRequest'),
		preview_request_rules: goStructJSONFields(read('internal/manager/rewrite_preview.go'), 'PreviewRequestRulesParams'),
		list_clients: []
	};
	BUSINESS_METHODS.forEach(function(method) {
		assert.deepEqual(specParams[method], schemas[method], 'RPC_SPEC 参数顺序应与 manager 结构体一致: ' + method);
	});
});

await test('init.d 的启动顺序、停止预算与 term_timeout 保持不变', function() {
	const initSource = read(INIT);
	const managerInstance = initSource.slice(
		initSource.indexOf('procd_open_instance manager'),
		initSource.indexOf('procd_close_instance')
	);
	const guardStart = initSource.indexOf('procd_open_instance guard');
	const guardInstance = initSource.slice(guardStart, initSource.indexOf('procd_close_instance', guardStart));
	assert.ok(initSource.indexOf('START=90') >= 0);
	assert.ok(initSource.indexOf('procd_open_instance manager') >= 0);
	assert.ok(initSource.indexOf('procd_open_instance guard') >= 0);
	assert.ok(initSource.indexOf('procd_set_param command "$PROG" run') >= 0);
	assert.ok(initSource.indexOf('procd_set_param command "$PROG" guard') >= 0);
	const stopBody = initSource.slice(initSource.indexOf('stop_service()'));
	assert.ok(stopBody.indexOf('procd_kill "$name" manager') >= 0);
	assert.ok(stopBody.indexOf('procd_kill "$name" guard') > stopBody.indexOf('procd_kill "$name" manager'));
	assert.ok(initSource.indexOf('GUARD_STATE=/var/run/capture-proxy/guard-state.json') >= 0);
	assert.ok(stopBody.indexOf('[ -e "$GUARD_STATE" ]') > stopBody.indexOf('procd_kill "$name" manager'));
	assert.ok(initSource.indexOf('MANAGER_STOP_WAIT_SECONDS=') >= 0);
	assert.ok(initSource.indexOf('GUARD_CLEANUP_WAIT_SECONDS=') >= 0);
	assert.ok(stopBody.indexOf('while [ "$i" -lt "$MANAGER_STOP_WAIT_SECONDS" ] && manager_pid_running') >= 0);
	assert.ok(stopBody.indexOf('while [ "$i" -lt "$GUARD_CLEANUP_WAIT_SECONDS" ] && [ -e "$GUARD_STATE" ]') >
		stopBody.indexOf('procd_kill "$name" manager'));
	assert.ok(stopBody.indexOf('procd_kill "$name" guard') > stopBody.indexOf('[ -e "$GUARD_STATE" ]'));
	assert.ok(initSource.indexOf('TERM_TIMEOUT_SECONDS=') >= 0);
	assert.ok(managerInstance.indexOf('procd_set_param term_timeout "$TERM_TIMEOUT_SECONDS"') >= 0);
	assert.ok(guardInstance.indexOf('procd_set_param term_timeout "$TERM_TIMEOUT_SECONDS"') >= 0);
	const stopBudgetMatch = /startStopTimeout\s*=\s*(\d+)\s*\*\s*time\.Second/.exec(read('internal/manager/manager.go'));
	const termTimeoutMatch = /TERM_TIMEOUT_SECONDS=(\d+)/.exec(initSource);
	const managerWaitMatch = /MANAGER_STOP_WAIT_SECONDS=(\d+)/.exec(initSource);
	assert.ok(stopBudgetMatch, 'manager.go 缺少 startStopTimeout');
	assert.ok(termTimeoutMatch && managerWaitMatch, 'init.d 缺少停止等待常量');
	assert.ok(Number(termTimeoutMatch[1]) > Number(stopBudgetMatch[1]), 'procd term_timeout 必须大于 manager 内部停止预算');
	assert.ok(Number(termTimeoutMatch[1]) <= Number(managerWaitMatch[1]), 'procd term_timeout 不应超过脚本停止等待');
});

await test('前端不写死插件 ID、无 console.log 与 LuCI 依赖', function() {
	listAssetJs().concat([ BASIC ]).forEach(function(file) {
		const source = read(file);
		assert.equal(source.indexOf('console.log') < 0, true, file + ' 不应输出 console.log');
		assert.equal(/tls_aia|tls_emudhra/.test(source), false, file + ' 不应写死插件 ID');
	});
	listAssetJs().forEach(function(file) {
		const source = read(file);
		assert.equal(/^'require\s/m.test(source), false, file + ' 不应保留 LuCI require');
		assert.equal(/\brequire\s*\(/.test(source), false, file + ' 不应调用 LuCI require');
		assert.equal(/\bL\.require\b|\bwindow\.L\b/.test(source), false, file + ' 不应依赖 LuCI 全局');
	});
	const settingsSource = read(WEB_DIR + '/views/settings.js');
	assert.ok(settingsSource.indexOf('修改后需重启 manager 生效') >= 0, '设置页应标注 flow_queue_size 需重启');
});

// ========== 独立 Web 运行时 ==========

await test('运行时 CP.dom.el 安全创建属性、文本与事件', function() {
	const env = createWebEnv();
	const CP = env.CP;
	const clicks = [];
	const node = CP.dom.el('input', {
		type: 'checkbox',
		id: 'cp-test',
		'class': 'a b',
		value: 0,
		checked: 'checked',
		disabled: false,
		title: '<b>危险</b>',
		style: { display: 'none' },
		click: function() { clicks.push('click'); }
	}, '文本 <img onerror=1>', '<b>加粗</b>', null, false);
	assert.equal(node.nodeType, 1);
	assert.equal(node.localName, 'input');
	assert.equal(node.getAttribute('type'), 'checkbox');
	assert.equal(node.getAttribute('id'), 'cp-test');
	assert.equal(node.className, 'a b');
	assert.equal(node.value, '0');
	assert.equal(node.checked, true);
	assert.equal(node.disabled, false);
	assert.equal(node.getAttribute('title'), '<b>危险</b>');
	assert.equal(node.style.display, 'none');
	assert.equal(node.childNodes.length, 2, 'null/false 子项应被跳过');
	assert.equal(node.childNodes[0].nodeType, 3);
	assert.equal(node.childNodes[0].textContent, '文本 <img onerror=1>');
	assert.equal(node.childNodes[1].nodeType, 3);
	assert.equal(node.childNodes[1].textContent, '<b>加粗</b>');
	assert.equal(textOf(node), '文本 <img onerror=1><b>加粗</b>');
	dispatch(node, 'click');
	assert.deepEqual(clicks, [ 'click' ]);
});

await test('运行时 CP.dom.content 替换子节点并安全追加文本', function() {
	const env = createWebEnv();
	const CP = env.CP;
	const root = CP.dom.el('div', {}, '旧内容', CP.dom.el('span', {}, '旧节点'));
	const child = CP.dom.el('em', {}, '新节点');
	const returned = CP.dom.content(root, [ child, '文本', null, false, [ '嵌套' ] ]);
	assert.equal(returned, root);
	assert.equal(root.childNodes.length, 3);
	assert.equal(root.childNodes[0], child);
	assert.equal(root.childNodes[1].nodeType, 3);
	assert.equal(textOf(root), '新节点文本嵌套');
	assert.equal(CP.dom.content(null, 'x'), null);
	CP.dom.append(root, [ '尾' ]);
	assert.equal(textOf(root), '新节点文本嵌套尾');
});

await test('运行时 CP.views 注册与重定义按现有实现覆盖', function() {
	const env = createWebEnv();
	const CP = env.CP;
	const first = { name: 'first' };
	const second = { name: 'second' };
	CP.views.define('alpha', first);
	assert.equal(CP.views.get('alpha'), first);
	CP.views.define('alpha', second);
	assert.equal(CP.views.get('alpha'), second, '同名视图重复注册应由后者覆盖');
	assert.equal(CP.views.get('missing'), null);
	assert.equal(CP.views.get('toString'), null);
});

await test('运行时 toast 类型、定时自动关闭与手动关闭', function() {
	const env = createWebEnv();
	const CP = env.CP;
	const runtimeSource = read(WEB_DIR + '/runtime.js');
	const toastTimeout = /setTimeout\(remove, type === 'error' \|\| type === 'warning' \? (\d+) : (\d+)\)/.exec(runtimeSource);
	assert.ok(toastTimeout, '无法解析 toast 定时时长');
	const warningTimeout = Number(toastTimeout[1]);
	const infoTimeout = Number(toastTimeout[2]);
	const warn = CP.runtime.notify('warn', '警告文本');
	assert.ok(warn.className.indexOf('cp-toast-warning') >= 0);
	assert.equal(warn.getAttribute('role'), 'alert');
	assert.ok(textOf(warn).indexOf('警告文本') >= 0);
	const container = env.document.getElementById('cp-toasts');
	assert.ok(container);
	assert.equal(container.childNodes.length, 1);
	const pending = env.timers.pending();
	assert.equal(pending.length, 1);
	assert.equal(pending[0].delay, warningTimeout);
	const close = warn.querySelector('.cp-toast-close');
	assert.equal(close.getAttribute('aria-label'), '关闭提示');
	dispatch(close, 'click');
	assert.equal(warn.parentNode, null);
	assert.equal(env.timers.pending().length, 0, '手动关闭应清除定时器');
	const info = CP.runtime.notify('unknown', '提示文本');
	assert.ok(info.className.indexOf('cp-toast-info') >= 0);
	assert.equal(info.getAttribute('role'), 'status');
	assert.equal(env.timers.pending()[0].delay, infoTimeout);
	assert.equal(env.document.getElementById('cp-toasts'), container, 'toast 容器应复用');
	env.timers.runAll();
	assert.equal(info.parentNode, null, '定时器到期应自动移除');
});

await test('运行时模态焦点陷阱、Escape、遮罩与焦点恢复', async function() {
	const env = createWebEnv();
	const CP = env.CP;
	const trigger = CP.dom.el('button', {}, '打开');
	env.document.body.appendChild(trigger);
	const app = CP.dom.el('div', { id: 'app' }, '应用');
	env.document.body.appendChild(app);
	trigger.focus();
	const modalPromise = CP.runtime.modal({
		title: '确认操作',
		content: CP.dom.el('p', {}, '内容'),
		actions: [
			{ label: '取消', value: false, className: 'btn' },
			{ label: '确认', value: true, className: 'cbi-button cbi-button-negative' }
		]
	});
	const overlay = env.document.querySelector('.cp-modal-overlay');
	const dialog = env.document.querySelector('.cp-modal-dialog');
	assert.ok(overlay && dialog);
	assert.equal(env.document.body.classList.contains('cp-modal-open'), true);
	assert.equal(app.getAttribute('aria-hidden'), 'true');
	assert.equal(dialog.getAttribute('role'), 'dialog');
	assert.equal(dialog.getAttribute('aria-modal'), 'true');
	const title = dialog.querySelector('.cp-modal-title');
	assert.ok(title);
	assert.equal(dialog.getAttribute('aria-labelledby'), title.getAttribute('id'));
	assert.ok(textOf(dialog).indexOf('确认操作') >= 0);
	const buttons = dialog.querySelectorAll('button');
	assert.equal(buttons.length, 2);
	assert.equal(env.document.activeElement, buttons[0], '初始焦点应在第一个可聚焦元素');
	dispatchDocument(env.document, 'keydown', { key: 'Tab', shiftKey: true });
	assert.equal(env.document.activeElement, buttons[1], '首元素 Shift+Tab 应聚焦最后元素');
	dispatchDocument(env.document, 'keydown', { key: 'Tab', shiftKey: false });
	assert.equal(env.document.activeElement, buttons[0], '最后元素 Tab 应回到首元素');
	trigger.focus();
	dispatchDocument(env.document, 'keydown', { key: 'Tab', shiftKey: false });
	assert.equal(env.document.activeElement, buttons[0], '焦点在模态外时 Tab 应拉回模态内');
	dispatchDocument(env.document, 'keydown', { key: 'Escape' });
	assert.equal(await modalPromise, null);
	assert.equal(env.document.querySelector('.cp-modal-overlay'), null);
	assert.equal(env.document.body.classList.contains('cp-modal-open'), false);
	assert.equal(app.getAttribute('aria-hidden'), null, '关闭后应移除 aria-hidden');
	assert.equal(env.timers.pending().length, 1, '焦点恢复应由定时器异步执行');
	env.timers.runAll();
	assert.equal(env.document.activeElement, trigger, '关闭后应恢复先前焦点');
});

await test('运行时模态动作结果、遮罩关闭与替换前一个模态', async function() {
	const env = createWebEnv();
	const CP = env.CP;
	const firstPromise = CP.runtime.modal({
		title: '选择',
		actions: [ { label: '取消', value: false }, { label: '确认', value: true } ]
	});
	const firstDialog = env.document.querySelector('.cp-modal-dialog');
	const confirmButton = firstDialog.querySelectorAll('button').find(function(button) { return textOf(button) === '确认'; });
	assert.ok(confirmButton);
	dispatch(confirmButton, 'click');
	assert.equal(await firstPromise, true);

	const overlayPromise = CP.runtime.modal({
		title: '遮罩',
		content: CP.dom.el('p', {}, '内容')
	});
	const overlay = env.document.querySelector('.cp-modal-overlay');
	dispatch(overlay, 'click');
	assert.equal(await overlayPromise, null);

	const replaced = CP.runtime.modal({
		title: '一',
		actions: [ { label: '一', value: 1 } ]
	});
	const active = CP.runtime.modal({
		title: '二',
		actions: [ { label: '二', value: 2 } ]
	});
	assert.equal(await replaced, null, '打开新模态应关闭前一个');
	const lastDialog = env.document.querySelector('.cp-modal-dialog');
	const lastButton = lastDialog.querySelectorAll('button')[0];
	dispatch(lastButton, 'click');
	assert.equal(await active, 2);
});

await test('CP.api.fetch 构造同源请求并解析成功响应', async function() {
	const env = createWebEnv({
		respond: function(record) {
			return Promise.resolve(jsonResponse(200, { url: record.url }));
		}
	});
	const CP = env.CP;
	const result = await CP.api.fetch('/api/test', {
		method: 'POST',
		headers: { 'x-custom': 'v', accept: 'application/json' },
		body: { a: 1 }
	});
	assert.deepEqual(result, { url: '/api/test' });
	const call = env.fetchCalls[0];
	assert.equal(call.url, '/api/test');
	assert.equal(call.init.method, 'POST');
	assert.equal(call.init.credentials, 'same-origin');
	assert.equal(call.init.cache, 'no-store');
	assert.equal(call.init.headers['x-custom'], 'v');
	assert.equal(call.init.headers.accept, 'application/json');
	assert.equal(Object.keys(call.init.headers).filter(function(key) { return key.toLowerCase() === 'accept'; }).length, 1,
		'Accept 头不应重复');
	assert.equal(call.init.headers['Content-Type'], 'application/json');
	assert.equal(call.init.body, JSON.stringify({ a: 1 }));

	const getResult = await CP.api.fetch('/api/other');
	assert.deepEqual(getResult, { url: '/api/other' });
	assert.equal(env.fetchCalls[1].init.method, 'GET');
	assert.equal(env.fetchCalls[1].init.headers.Accept, 'application/json');
	assert.equal(env.fetchCalls[1].init.body, undefined);
});

await test('CP.api.fetch 处理 401 回调、429 Retry-After 与网络错误', async function() {
	const unauthorized = [];
	const env = createWebEnv({
		respond: function(record) {
			if (record.url === '/api/unauth')
				return Promise.resolve(jsonResponse(401, { error: { code: 'unauthorized', message: '未登录', details: { a: 1 } } }));
			if (record.url === '/api/unauth-skip')
				return Promise.resolve(jsonResponse(401, { error: { code: 'unauthorized', message: '未登录' } }));
			if (record.url === '/api/rate')
				return Promise.resolve(jsonResponse(429, { error: { code: 'login_rate_limited', message: '登录失败次数过多' } }, { 'Retry-After': '7' }));
			if (record.url === '/api/badjson')
				return Promise.resolve(rawResponse(200, 'not-json'));
			return Promise.reject(new Error('底层失败'));
		}
	});
	const CP = env.CP;
	CP.auth.handleUnauthorized = function(err) { unauthorized.push(err); };

	await assert.rejects(CP.api.fetch('/api/unauth'), function(err) {
		return err.code === 'unauthorized' && err.message === '未登录' && err.status === 401 &&
			err.reported === true && err.details.a === 1;
	});
	assert.equal(unauthorized.length, 1);
	assert.equal(unauthorized[0].reported, true);

	await assert.rejects(CP.api.fetch('/api/unauth-skip', { skipUnauthorized: true }), function(err) {
		return err.code === 'unauthorized' && err.status === 401 && err.reported === undefined;
	});
	assert.equal(unauthorized.length, 1, 'skipUnauthorized 不应触发会话失效回调');

	await assert.rejects(CP.api.fetch('/api/rate'), function(err) {
		return err.code === 'login_rate_limited' && err.status === 429 && err.retryAfter === 7;
	});
	await assert.rejects(CP.api.fetch('/api/badjson'), function(err) {
		return err.code === 'invalid_response' && err.status === 200;
	});
	await assert.rejects(CP.api.fetch('/api/network'), function(err) {
		return err.code === 'network_error' &&
			err.message.indexOf('无法连接管理服务') >= 0 && err.cause instanceof Error;
	});

	const syncEnv = createWebEnv({
		respond: function() { throw new Error('同步失败'); }
	});
	await assert.rejects(syncEnv.CP.api.fetch('/api/sync'), function(err) {
		return err.code === 'network_error' && err.cause && err.cause.message === '同步失败';
	});
});

await test('CP.session 初始值保留空会话并支持已有会话', function() {
	const env = createWebEnv();
	assert.deepEqual(env.CP.session, { authenticated: false, username: '', csrf: '' });
	assert.equal(typeof(env.CP.auth.handleUnauthorized), 'function');
	const session = { authenticated: true, username: 'admin', csrf: 'tok' };
	const seeded = createWebEnv({ seed: { session: session } });
	assert.equal(seeded.CP.session, session, '已有 session 应保留');
});

await test('会话接口返回未认证时只显示登录页', async function() {
	let viewLoaded = false;
	const env = createWebEnv({
		hash: '#/overview',
		respond: function(record) {
			if (record.url === '/api/session')
				return Promise.resolve(jsonResponse(200, { authenticated: false }));
			return Promise.reject(new Error('未预期请求 ' + record.url));
		}
	});
	const app = env.document.createElement('main');
	app.setAttribute('id', 'app');
	env.document.body.appendChild(app);
	env.CP.views.define('overview', {
		load: function() {
			viewLoaded = true;
			return Promise.resolve({});
		},
		render: function() {
			return env.CP.dom.el('div', {}, '管理内容');
		}
	});
	loadApp(env);
	await settle(2);
	assert.equal(viewLoaded, false, '未认证不应加载业务视图');
	assert.equal(env.CP.session.authenticated, false);
	const text = textOf(app);
	assert.ok(text.indexOf('登录') >= 0);
	assert.ok(text.indexOf('管理内容') < 0);
});

await test('会话 401 后清除 CP.session 并回到登录页', async function() {
	let rpcRequests = 0;
	const env = createWebEnv({
		hash: '#/overview',
		respond: function(record) {
			if (record.url === '/api/session')
				return Promise.resolve(jsonResponse(200, { authenticated: true, username: 'admin', csrf_token: 'csrf-1' }));
			if (record.url === '/api/rpc') {
				rpcRequests++;
				return Promise.resolve(jsonResponse(401, { error: { code: 'unauthorized', message: '未登录或会话已过期' } }));
			}
			return Promise.reject(new Error('未预期请求 ' + record.url));
		}
	});
	const app = env.document.createElement('main');
	app.setAttribute('id', 'app');
	env.document.body.appendChild(app);
	env.CP.views.define('overview', {
		load: function() {
			return env.CP.api.fetch('/api/rpc', {
				method: 'POST',
				headers: { 'X-CSRF-Token': env.CP.session.csrf },
				body: { method: 'status' }
			});
		},
		render: function() {
			return env.CP.dom.el('div', {}, '管理内容');
		}
	});
	loadApp(env);
	await settle(3);
	assert.equal(rpcRequests, 1);
	assert.deepEqual(env.CP.session, { authenticated: false, username: '', csrf: '' });
	const text = textOf(app);
	assert.ok(text.indexOf('会话已过期，请重新登录') >= 0, '登录页应提示会话过期');
	assert.ok(text.indexOf('管理内容') < 0, '过期后不应保留管理内容');
	assert.equal(env.document.title, '登录 · 抓包代理');
});

for (const target of [ '/api/rpc', '/api/logout' ]) {
	await test(target + ' 检测到其他标签页变更会话时清空旧页，不重放操作', async function() {
		const env = createViewEnv({
			view: 'overview',
			respond: record => {
				if (record.url === '/api/session')
					return jsonResponse(200, { authenticated: true, username: 'test', csrf_token: 'test' });
				if (record.url === target && record.body?.method !== 'status')
					return jsonResponse(403, { error: { code: 'csrf_failed' } });
				return jsonResponse(200, { result: { version: 'old-page' } });
			}
		});
		const body = env.document.body;
		body.appendChild(env.CP.dom.el('main', { id: 'app' }));
		loadApp(env);
		await settle();
		assert.match(textOf(body), /old-page/);
		if (target === '/api/logout')
			click(findButtonByText(body, '退出'));
		else
			await assert.rejects(env.CP.common.call('clear_flows', {}), { code: 'csrf_failed' });
		await settle();
		assert.equal(env.fetchCalls.filter(r => r.url === target && r.body?.method !== 'status').length, 1);
		assert.equal(env.CP.session.authenticated, false);
		assert.doesNotMatch(textOf(body), /old-page/);
		assert.match(textOf(body), /重新登录/);
	});
}

await test('溢出的详情可用键盘聚焦，且有可访问名称', function() {
	const env = createWebEnv();
	const create = env.document.createElement.bind(env.document);
	env.document.createElement = function(tag) {
		return Object.assign(create(tag), { scrollHeight: 900, clientHeight: 450 });
	};
	env.CP.runtime.modal({ title: 'Flow 详情', content: 'detail' });
	const region = env.document.querySelector('.cp-modal-body');
	assert.equal(region.getAttribute('tabindex'), '0');
	assert.equal(region.getAttribute('aria-labelledby'), env.document.querySelector('.cp-modal-title').id);
	assert.equal(env.document.activeElement, region);
	dispatchDocument(env.document, 'keydown', { key: 'Tab', shiftKey: true });
	assert.equal(env.document.activeElement.localName, 'button');
});

// ========== common 行为 ==========

await test('common.unwrap 与 call 解包 result/error 及异常响应', async function() {
	const env = createViewEnv({
		respond: rpcRespond({
			status: function() { return { result: { revision: 3 } }; },
			get_config: function() {
				return { error: { code: 'revision_conflict', message: '配置版本已变化', details: { current_revision: 4 } } };
			}
		})
	});
	const common = env.CP.common;
	assert.deepEqual(common.unwrap({ result: null }), null);
	assert.equal(common.unwrap({ result: { a: 1 } }).a, 1);
	assert.equal(common.unwrap({ result: 1, unexpected: true }), 1);
	assert.throws(function() {
		common.unwrap({ error: { code: 'x', message: '错误', details: { n: 1 } } });
	}, function(err) {
		return err.code === 'x' && err.message === '错误' && err.details.n === 1;
	});
	assert.throws(function() { common.unwrap({ something: 'else' }); }, function(err) {
		return err.code === 'invalid_response';
	});

	const status = await common.call('status', {});
	assert.deepEqual(status, { revision: 3 });
	await assert.rejects(common.call('get_config', {}), function(err) {
		return err.code === 'revision_conflict' && err.message === '配置版本已变化' &&
			err.details.current_revision === 4 && err.status === 409;
	});
	await assert.rejects(common.call('not_a_method', {}), function(err) {
		return err.code === 'bad_request';
	});
	assert.equal(env.fetchCalls.length, 2, '未知方法不应发起请求');
});

await test('风险确认后以 risk_acknowledged=true 重试一次', async function() {
	let applyCalls = 0;
	const env = createViewEnv({
		respond: rpcRespond({
			apply_config: function(params) {
				applyCalls++;
				if (applyCalls === 1) {
					return { error: {
						code: 'risk_acknowledgement_required',
						message: '关闭 eMudhra 安全基线需要显式确认风险',
						details: { devices: [ { mac: '02:00:00:00:00:01', name: '手机' } ] }
					} };
				}
				return { result: { revision: 2, config: params.config } };
			}
		})
	});
	const common = env.CP.common;
	const notifications = recordNotifications(env);
	const modals = [];
	env.CP.runtime.modal = function(options) {
		modals.push(options);
		return Promise.resolve(true);
	};
	const result = await common.applyConfig({ revision: 1, capture_enabled: false }, 1, { successMessage: '已应用' });
	assert.equal(result.revision, 2);
	assert.equal(applyCalls, 2);
	const applyRecords = rpcCalls(env, 'apply_config');
	assert.equal(applyRecords.length, 2);
	assert.equal(applyRecords[0].body.params.risk_acknowledged, false);
	assert.equal(applyRecords[1].body.params.risk_acknowledged, true);
	assert.equal(applyRecords[0].body.params.expected_revision, 1);
	assert.equal(applyRecords[1].body.params.expected_revision, 1);
	assert.deepEqual(applyRecords[0].body.params.config, { revision: 1, capture_enabled: false });
	assert.equal(modals.length, 1);
	assert.equal(modals[0].title, '确认风险');
	const modalText = textOf(modals[0].content);
	assert.ok(modalText.indexOf('手机') >= 0 && modalText.indexOf('02:00:00:00:00:01') >= 0);
	assert.ok(modalText.indexOf('risk_acknowledged=true') >= 0);
	assert.ok(notifications.some(function(n) { return n.type === 'info' && n.message === '已应用'; }));
});

await test('取消风险确认不重试且不提示错误', async function() {
	const env = createViewEnv({
		respond: rpcRespond({
			apply_config: function() {
				return { error: {
					code: 'risk_acknowledgement_required',
					message: '需要确认风险',
					details: { devices: [] }
				} };
			}
		})
	});
	const common = env.CP.common;
	const notifications = recordNotifications(env);
	env.CP.runtime.modal = function() { return Promise.resolve(false); };
	await assert.rejects(common.applyConfig({ revision: 1 }, 1, {}), function(err) {
		return err.cancelled === true && err.code === 'cancelled' && err.reported === true;
	});
	assert.equal(rpcCalls(env, 'apply_config').length, 1);
	assert.equal(notifications.filter(function(n) { return n.type === 'error'; }).length, 0);
});

await test('revision_conflict 重新 get_config 后更新 store 并提示', async function() {
	const fresh = { revision: 5, config: { revision: 5, capture_enabled: true } };
	let conflictCallbacks = 0;
	const env = createViewEnv({
		respond: rpcRespond({
			apply_config: function() {
				return { error: { code: 'revision_conflict', message: '配置版本已变化', details: { current_revision: 5 } } };
			},
			get_config: function() { return { result: fresh }; }
		})
	});
	const common = env.CP.common;
	const notifications = recordNotifications(env);
	const store = { revision: 1, config: { revision: 1, capture_enabled: false } };
	await assert.rejects(common.saveConfig(store, { revision: 1, capture_enabled: true }, {
		onConflictReload: function(next) {
			conflictCallbacks++;
			assert.deepEqual(next, fresh);
		}
	}), function(err) {
		return err.code === 'revision_conflict' && err.reported === true;
	});
	assert.equal(conflictCallbacks, 1);
	assert.equal(rpcCalls(env, 'apply_config').length, 1);
	assert.equal(rpcCalls(env, 'get_config').length, 1);
	assert.equal(store.revision, 5);
	assert.deepEqual(store.config, fresh.config);
	assert.ok(notifications.some(function(n) {
		return n.type === 'warning' && n.message.indexOf('已重新加载配置') >= 0;
	}));
});

await test('revision_conflict 重载完成前不更新 store', async function() {
	let resolveGate;
	const gate = new Promise(function(resolve) { resolveGate = resolve; });
	const fresh = { revision: 5, config: { revision: 5 } };
	const env = createViewEnv({
		respond: rpcRespond({
			apply_config: function() {
				return { error: { code: 'revision_conflict', message: '配置版本已变化' } };
			},
			get_config: function() { return { result: fresh }; }
		})
	});
	const common = env.CP.common;
	const notifications = recordNotifications(env);
	const store = { revision: 1, config: { revision: 1 } };
	let callbackCalled = false;
	let settled = false;
	const saving = common.saveConfig(store, { revision: 1 }, {
		onConflictReload: function(next) {
			callbackCalled = true;
			assert.equal(next.revision, 5);
			return gate;
		}
	});
	saving.then(function() { settled = true; }, function() { settled = true; });
	await settle(2);
	assert.equal(callbackCalled, true);
	assert.equal(settled, false, '重载完成前不应结束');
	assert.equal(store.revision, 1, '重载完成前 store 应保持旧值');
	assert.equal(notifications.filter(function(n) { return n.type === 'warning'; }).length, 0);
	resolveGate();
	await assert.rejects(saving, function(err) {
		return err.code === 'revision_conflict' && err.reported === true;
	});
	assert.equal(store.revision, 5);
	assert.deepEqual(store.config, fresh.config);
	assert.ok(notifications.some(function(n) {
		return n.type === 'warning' && n.message.indexOf('已重新加载配置') >= 0;
	}));
});

await test('revision_conflict 重载失败保持旧 store 且只提示一次', async function() {
	let rejectRefresh;
	const failingGate = new Promise(function(resolve, reject) { rejectRefresh = reject; });
	const refreshError = new Error('刷新失败');
	const fresh = { revision: 6, config: { revision: 6 } };
	const env = createViewEnv({
		respond: rpcRespond({
			apply_config: function() {
				return { error: { code: 'revision_conflict', message: '配置版本已变化' } };
			},
			get_config: function() { return { result: fresh }; }
		})
	});
	const common = env.CP.common;
	const notifications = recordNotifications(env);
	const store = { revision: 1, config: { revision: 1 } };
	let reportedRefreshError = null;
	const saving = common.saveConfig(store, { revision: 1 }, {
		onConflictReload: function() {
			reportedRefreshError = common.notifyError(refreshError);
			return failingGate;
		}
	});
	const checked = assert.rejects(saving, function(err) {
		return err.code === 'revision_conflict' && err.reported === true;
	});
	await settle(2);
	assert.equal(store.revision, 1);
	assert.ok(reportedRefreshError);
	rejectRefresh(reportedRefreshError);
	await checked;
	assert.equal(store.revision, 1, '重载失败后 store 应保持旧值');
	assert.equal(notifications.filter(function(n) {
		return n.type === 'error' && n.message.indexOf('刷新失败') >= 0;
	}).length, 1, '页面已提示的刷新错误不应重复提示');
	assert.equal(notifications.some(function(n) { return n.message.indexOf('已重新加载配置') >= 0; }), false);
	assert.ok(notifications.some(function(n) {
		return n.type === 'warning' && n.message.indexOf('手动刷新') >= 0;
	}));
});

await test('通用助手：MAC 规范化、插件 JSON 校验、正文安全解码与文本行解析', function() {
	const env = createViewEnv();
	const common = env.CP.common;
	assert.equal(common.validateMAC('02:00:00:00:00:01'), '02:00:00:00:00:01');
	assert.equal(common.validateMAC('AA-BB-CC-DD-EE-FF'), 'aa:bb:cc:dd:ee:ff');
	assert.equal(common.validateMAC('0200.0000.0001'), '02:00:00:00:00:01');
	assert.throws(function() { common.validateMAC('01:00:00:00:00:01'); }, /组播/);
	assert.throws(function() { common.validateMAC('00:00:00:00:00:00'); }, /全零/);
	assert.throws(function() { common.validateMAC('02:00:00:00:00'); }, /格式/);

	assert.deepEqual(common.parseJSONParams(' {"a": {"b": 1}} ', 'x'), { a: { b: 1 } });
	assert.equal(common.parseJSONParams('   ', 'x'), undefined);
	assert.throws(function() { common.parseJSONParams('{bad', '插件参数'); }, /插件参数 不是合法 JSON/);
	assert.deepEqual(common.parseLines(' a.com\n\n *.b.com \r\n'), [ 'a.com', '*.b.com' ]);

	const textSample = common.decodeBodySample(Buffer.from('hello, 世界').toString('base64'));
	assert.equal(textSample.kind, 'text');
	assert.equal(textSample.text, 'hello, 世界');
	assert.equal(textSample.bytes, Buffer.byteLength('hello, 世界'));

	const binaryBase64 = Buffer.from([ 0, 1, 2, 0xff ]).toString('base64');
	const binary = common.decodeBodySample(binaryBase64);
	assert.equal(binary.kind, 'base64');
	assert.equal(binary.text, binaryBase64);
	assert.equal(binary.bytes, 4);

	const controlBase64 = Buffer.from([ 0x61, 0x00, 0x62 ]).toString('base64');
	const control = common.decodeBodySample(controlBase64);
	assert.equal(control.kind, 'base64');
	assert.equal(control.text, controlBase64);

	const broken = common.decodeBodySample('not-base64-@@@');
	assert.equal(broken.kind, 'base64');
	assert.equal(broken.text, 'not-base64-@@@');
	assert.equal(broken.bytes, 0);
	assert.deepEqual(common.decodeBodySample(null), { kind: 'empty', text: '', bytes: 0 });
	assert.deepEqual(common.decodeBodySample(''), { kind: 'empty', text: '', bytes: 0 });
});

await test('插件编辑器：三态覆盖、JSON 参数校验与未知条目保留', function() {
	const env = createViewEnv();
	const common = env.CP.common;
	const catalog = [
		{ id: 'plugin-a', name: '插件甲', available: true, default_enabled: true },
		{ id: 'plugin-b', name: '插件乙', available: false, default_enabled: false }
	];
	const existing = [
		{ id: 'plugin-a', enabled: false, params: { keep: 1 }, extra: 'x' },
		{ id: 'legacy-plugin', enabled: true }
	];
	const editor = common.pluginsEditor(catalog, existing);
	const selects = editor.node.querySelectorAll('select');
	const textareas = editor.node.querySelectorAll('textarea');
	assert.equal(selects.length, 2);
	assert.equal(textareas.length, 2);
	let result = editor.read();
	const first = result.find(function(item) { return item.id === 'plugin-a'; });
	assert.equal(first.enabled, false);
	assert.deepEqual(first.params, { keep: 1 });
	assert.equal(first.extra, 'x');
	assert.equal(result.some(function(item) { return item.id === 'plugin-b'; }), false, '继承且无参数不写条目');
	assert.deepEqual(result.find(function(item) { return item.id === 'legacy-plugin'; }), { id: 'legacy-plugin', enabled: true });

	selects[0].value = 'on';
	textareas[0].value = '{"a":1}';
	result = editor.read();
	const changed = result.find(function(item) { return item.id === 'plugin-a'; });
	assert.equal(changed.enabled, true);
	assert.deepEqual(changed.params, { a: 1 });
	assert.equal(changed.extra, 'x');

	textareas[0].value = '{bad';
	assert.throws(function() { editor.read(); }, /插件 plugin-a 参数 不是合法 JSON/);

	const onOption = selects[1].querySelectorAll('option').find(function(option) { return option.value === 'on'; });
	assert.equal(onOption.getAttribute('disabled'), '', '不可用插件的启用选项应禁用');
});

// ========== 独立 Web 页面行为 ==========

function makeUpstreamConfig() {
	return {
		revision: 1,
		devices: [],
		routes: [ { id: 'r-p1', pattern: 'example.com', upstream_id: 'p1', enabled: true } ],
		route_defaults: { fallback_direct: false, priority: 0 },
		limits: { dial_timeout: '10s' },
		upstreams: [
			{
				id: 'p1', name: '有密码', scheme: 'https', host: 'proxy.example.com', port: 8443,
				username: 'user', password_set: true, dial_timeout: '10s',
				tls: { ca: 'OLD-CA', server_name: 'old.example.com' }
			},
			{ id: 'p2', name: '无密码', scheme: 'http', host: 'proxy2.example.com', port: 8080, dial_timeout: '10s', tls: {} }
		]
	};
}

function createUpstreamEnv() {
	let current = makeUpstreamConfig();
	const env = createViewEnv({
		view: 'upstreams',
		respond: rpcRespond({
			status: function() { return { result: { revision: current.revision } }; },
			get_config: function() { return { result: { revision: current.revision, config: current } }; },
			apply_config: function(params) {
				current = Object.assign({}, params.config, { revision: params.expected_revision + 1 });
				return { result: { revision: current.revision, config: current } };
			}
		})
	});
	return { env: env, current: function() { return current; } };
}

function upstreamEditorValues(overrides) {
	return Object.assign({
		id: 'p1',
		idInput: { value: 'p1' },
		nameInput: { value: '有密码' },
		schemeSelect: { value: 'https' },
		hostInput: { value: 'proxy.example.com' },
		portInput: { value: '8443' },
		usernameInput: { value: 'user' },
		passwordInput: { value: '' },
		clearPasswordInput: { checked: false },
		caInput: { value: 'OLD-CA' },
		serverNameInput: { value: 'old.example.com' },
		timeoutInput: { value: '10s' }
	}, overrides || {});
}

async function saveUpstreamCase(overrides) {
	const created = createUpstreamEnv();
	const view = makeView(created.env, 'upstreams');
	view.store = { revision: 1, config: makeUpstreamConfig() };
	view.root = created.env.CP.dom.el('div');
	view.upstreamEditor = upstreamEditorValues(overrides);
	await view.saveUpstream();
	const records = rpcCalls(created.env, 'apply_config');
	assert.equal(records.length, 1, '应提交一次 apply_config');
	return records[0].body.params;
}

await test('上游密码：保留、替换、清除与新上游无密码', async function() {
	const keptParams = await saveUpstreamCase();
	const kept = keptParams.config.upstreams.find(function(item) { return item.id === 'p1'; });
	assert.equal(kept.password, '');
	assert.equal(kept.password_set, true);

	const replacedParams = await saveUpstreamCase({ passwordInput: { value: 'new-secret' } });
	const replaced = replacedParams.config.upstreams.find(function(item) { return item.id === 'p1'; });
	assert.equal(replaced.password, 'new-secret');
	assert.equal(replaced.password_set, false);

	const clearedParams = await saveUpstreamCase({
		passwordInput: { value: 'ignored-secret' },
		clearPasswordInput: { checked: true }
	});
	const cleared = clearedParams.config.upstreams.find(function(item) { return item.id === 'p1'; });
	assert.equal(cleared.password, '');
	assert.equal(cleared.password_set, false);

	const created = createUpstreamEnv();
	const view = makeView(created.env, 'upstreams');
	view.store = { revision: 1, config: makeUpstreamConfig() };
	view.root = created.env.CP.dom.el('div');
	view.upstreamEditor = {
		id: null,
		idInput: { value: 'p3' },
		nameInput: { value: '新上游' },
		schemeSelect: { value: 'http' },
		hostInput: { value: 'proxy3.example.com' },
		portInput: { value: '3128' },
		usernameInput: { value: '' },
		passwordInput: { value: '' },
		clearPasswordInput: null,
		caInput: { value: '' },
		serverNameInput: { value: '' },
		timeoutInput: { value: '10s' }
	};
	await view.saveUpstream();
	const record = rpcCalls(created.env, 'apply_config')[0];
	const added = record.body.params.config.upstreams.find(function(item) { return item.id === 'p3'; });
	assert.ok(added);
	assert.equal('password' in added, false);
	assert.equal('password_set' in added, false);
});

await test('上游切换非 https 时清理 TLS 字段', async function() {
	for (const scheme of [ 'http', 'socks5' ]) {
		const params = await saveUpstreamCase({
			schemeSelect: { value: scheme },
			caInput: { value: 'NEW-CA' },
			serverNameInput: { value: 'new.example.com' }
		});
		const upstream = params.config.upstreams.find(function(item) { return item.id === 'p1'; });
		assert.equal('ca' in upstream.tls, false, scheme + ' 应清理 tls.ca');
		assert.equal('server_name' in upstream.tls, false, scheme + ' 应清理 tls.server_name');
	}
	const https = await saveUpstreamCase({
		schemeSelect: { value: 'https' },
		caInput: { value: 'NEW-CA' },
		serverNameInput: { value: 'new.example.com' }
	});
	const kept = https.config.upstreams.find(function(item) { return item.id === 'p1'; });
	assert.equal(kept.tls.ca, 'NEW-CA');
	assert.equal(kept.tls.server_name, 'new.example.com');
});

await test('上游编辑器密码不回显且仅已保存密码时显示清除选项', function() {
	const created = createUpstreamEnv();
	const view = makeView(created.env, 'upstreams');
	view.store = { revision: 1, config: makeUpstreamConfig() };
	view.upstreamEditor = { id: 'p1' };
	let nodes = view.buildUpstreamEditor();
	assert.ok(view.upstreamEditor.clearPasswordInput, '已保存密码应显示清除选项');
	assert.equal(view.upstreamEditor.passwordInput.value, '', '密码输入不得回显');
	assert.equal(view.upstreamEditor.passwordInput.getAttribute('type'), 'password');
	assert.equal(view.upstreamEditor.passwordInput.getAttribute('autocomplete'), 'new-password');
	assert.ok(textOf(nodes).indexOf('清除已保存密码') >= 0);
	view.upstreamEditor = { id: 'p2' };
	nodes = view.buildUpstreamEditor();
	assert.equal(view.upstreamEditor.clearPasswordInput, null);
	assert.equal(textOf(nodes).indexOf('清除已保存密码'), -1);
});

await test('删除上游确认：取消不提交，确认后级联删除引用路由', async function() {
	const created = createUpstreamEnv();
	const view = makeView(created.env, 'upstreams');
	view.store = { revision: 1, config: makeUpstreamConfig() };
	view.root = created.env.CP.dom.el('div');
	const modals = stubModal(created.env, false);
	await view.deleteUpstream('p1');
	assert.equal(rpcCalls(created.env, 'apply_config').length, 0, '取消删除不应提交');
	assert.equal(modals.length, 1);
	assert.equal(modals[0].title, '删除上游代理');
	const modalText = textOf(modals[0].content);
	assert.ok(modalText.indexOf('有密码') >= 0 && modalText.indexOf('p1') >= 0);
	assert.ok(modalText.indexOf('1 条路由') >= 0);
	const confirmAction = modals[0].actions.find(function(action) { return action.value === true; });
	assert.ok(confirmAction && confirmAction.className.indexOf('cbi-button-negative') >= 0);

	const confirmed = createUpstreamEnv();
	const confirmView = makeView(confirmed.env, 'upstreams');
	confirmView.store = { revision: 1, config: makeUpstreamConfig() };
	confirmView.root = confirmed.env.CP.dom.el('div');
	stubModal(confirmed.env, true);
	await confirmView.deleteUpstream('p1');
	const record = rpcCalls(confirmed.env, 'apply_config')[0];
	assert.ok(record, '确认删除应提交 apply_config');
	const candidate = record.body.params.config;
	assert.equal(candidate.upstreams.some(function(item) { return item.id === 'p1'; }), false);
	assert.equal(candidate.routes.some(function(route) { return route.upstream_id === 'p1'; }), false,
		'引用该上游的路由应一并删除');
	assert.equal(candidate.upstreams.some(function(item) { return item.id === 'p2'; }), true);
});

function setDiagnoseInputs(view, values) {
	view.deviceInput = { value: values.device_mac === undefined ? '' : values.device_mac };
	view.destinationInput = { value: values.destination_ip === undefined ? '93.184.216.34' : values.destination_ip };
	view.portInput = { value: values.port === undefined ? '443' : values.port };
	view.sniInput = { value: values.sni === undefined ? '' : values.sni };
	view.hostInput = { value: values.host === undefined ? '' : values.host };
	view.methodInput = { value: values.method === undefined ? '' : values.method };
	view.alpnInput = { value: values.alpn === undefined ? '' : values.alpn };
	view.echInput = { checked: !!values.ech };
}

await test('诊断表单：MAC 规范化、字段校验与请求规范化', async function() {
	const env = createViewEnv({
		view: 'diagnose',
		respond: rpcRespond({
			diagnose: function() { return { result: { path: 'not_captured' } }; }
		})
	});
	const view = makeView(env, 'diagnose');
	view.store = { status: {}, config: { devices: [] }, revision: 1 };
	view.draw = function() {};
	function read(overrides) {
		setDiagnoseInputs(view, Object.assign({
			device_mac: '02:00:00:00:00:01',
			destination_ip: '93.184.216.34',
			port: '443',
			sni: ' example.com ',
			host: ' host.example ',
			method: '',
			alpn: 'h2, http/1.1',
			ech: true
		}, overrides || {}));
		return view.readForm();
	}
	[
		[ '02:00:00:00:00:01', '02:00:00:00:00:01' ],
		[ '02-00-00-00-00-01', '02:00:00:00:00:01' ],
		[ '0200.0000.0001', '02:00:00:00:00:01' ],
		[ 'AA:BB:CC:DD:EE:FF', 'aa:bb:cc:dd:ee:ff' ],
		[ 'AA-BB-CC-DD-EE-FF', 'aa:bb:cc:dd:ee:ff' ],
		[ 'aabb.ccdd.eeff', 'aa:bb:cc:dd:ee:ff' ]
	].forEach(function(pair) {
		assert.equal(read({ device_mac: pair[0] }).device_mac, pair[1], 'MAC 规范化失败: ' + pair[0]);
	});
	assert.equal(read({ device_mac: '   ' }).device_mac, '');
	[ 'not-a-mac', '00:00:00:00:00:00', '01:00:00:00:00:01' ].forEach(function(mac) {
		assert.throws(function() { read({ device_mac: mac }); }, /MAC/);
	});
	assert.throws(function() { read({ destination_ip: '   ' }); }, /目的 IPv4 不能为空/);
	[ '0', '65536', 'abc', '443.5' ].forEach(function(port) {
		assert.throws(function() { read({ port: port }); }, /目的端口必须是 1–65535 的整数/);
	});
	assert.deepEqual(read({}), {
		device_mac: '02:00:00:00:00:01',
		destination_ip: '93.184.216.34',
		port: 443,
		sni: 'example.com',
		host: 'host.example',
		method: 'GET',
		alpn: [ 'h2', 'http/1.1' ],
		ech: true
	});

	setDiagnoseInputs(view, {
		device_mac: 'AA-BB-CC-DD-EE-FF',
		destination_ip: '93.184.216.34',
		port: '443',
		sni: 'example.com',
		host: '',
		method: '',
		alpn: 'h2',
		ech: false
	});
	await view.diagnose();
	const diagnoseRecords = rpcCalls(env, 'diagnose');
	assert.equal(diagnoseRecords.length, 1);
	assert.deepEqual(diagnoseRecords[0].body.params, {
		device_mac: 'aa:bb:cc:dd:ee:ff',
		destination_ip: '93.184.216.34',
		port: 443,
		sni: 'example.com',
		host: '',
		method: 'GET',
		alpn: [ 'h2' ],
		ech: false
	});
});

function makeSettingsConfig(overrides) {
	const base = {
		network: { lan_interface: 'br-lan', exclude_cidrs: [] },
		dns: { fake_prefix: '198.18.0.0/16', fake_ttl: '30s', negative_ttl: '0s', port_base: 1536 },
		proxy: {
			port_base: 15360,
			sni_read_timeout: '5s',
			sni_read_limit: 32768,
			capture_ports: [ { port: 80, protocol: 'http' } ]
		},
		limits: {
			websocket_idle_timeout: '10m',
			max_devices: 8,
			max_connections_per_device: 64,
			max_connections_total: 256,
			max_h2_streams_per_connection: 16,
			max_dns_queries_per_second: 100,
			flow_queue_size: 1024,
			dial_timeout: '10s'
		},
		flows: { retention: '24h', body_sample_max: 65536 },
		plugins: { default_enabled: false, emudhra_guard: { default_enabled: false } },
		mcp: { enabled: false, listen: '127.0.0.1:8787', token_set: false },
		devices: [],
		upstreams: []
	};
	return Object.assign(base, overrides || {});
}

function createSettingsEnv(overrides) {
	const env = createViewEnv({
		view: 'settings',
		respond: rpcRespond({
			status: function() { return { result: {} }; },
			get_config: function() { return { result: { revision: 1, config: makeSettingsConfig(overrides) } }; }
		})
	});
	const view = makeView(env, 'settings');
	view.root = env.CP.dom.el('div');
	return { env: env, view: view };
}

function fillSettingsInputs(view, mcp) {
	view.lanInput.value = 'br-lan';
	view.excludeInput.value = '';
	view.fakePrefixInput.value = '198.18.0.0/16';
	view.fakeTtlInput.value = '30s';
	view.negativeTtlInput.value = '0s';
	view.dnsPortBaseInput.value = '1536';
	view.proxyPortBaseInput.value = '15360';
	view.sniTimeoutInput.value = '5s';
	view.sniLimitInput.value = '32768';
	view.wsIdleInput.value = '10m';
	view.maxDevicesInput.value = '8';
	view.maxConnsPerDeviceInput.value = '64';
	view.maxConnsTotalInput.value = '256';
	view.maxH2StreamsInput.value = '16';
	view.maxDnsQpsInput.value = '100';
	view.flowQueueInput.value = '1024';
	view.dialTimeoutInput.value = '10s';
	view.flowRetentionInput.value = '24h';
	view.bodySampleMaxInput.value = '65536';
	view.pluginsDefaultInput.checked = false;
	view.emudhraDefaultInput.checked = false;
	view.mcpEnabledInput.checked = !!mcp.enabled;
	view.mcpListenInput.value = mcp.listen || '';
	view.mcpTokenInput.value = '';
}

await test('设置页 SNI/正文上限包含 max 属性与准确提示', function() {
	const created = createSettingsEnv();
	created.view.store = { status: {}, config: makeSettingsConfig(), revision: 1 };
	const nodes = created.view.build();
	const sniMax = 32 * 1024;
	const bodyMax = 128 * 1024;
	assert.equal(created.view.sniLimitInput.getAttribute('max'), String(sniMax));
	assert.equal(created.view.bodySampleMaxInput.getAttribute('max'), String(bodyMax));
	const text = textOf(nodes);
	assert.ok(text.indexOf('ClientHello') >= 0 && text.indexOf('MITM HTTP 请求头') >= 0 &&
		text.indexOf('上游响应头') >= 0, 'SNI 上限提示应反映读取用途');
	assert.ok(text.indexOf('上限 ' + sniMax + ' 字节') >= 0);
	assert.ok(text.indexOf('请求与响应各自最多采样') >= 0);
	assert.ok(text.indexOf('上限 ' + bodyMax + ' 字节') >= 0);
	assert.ok(text.indexOf('捕获总开关、Web 监听地址、管理员用户名与密码不在本页修改') >= 0);
});

await test('设置页 MCP：令牌只写不回显、生成/清空、无令牌拒绝与重启提示', async function() {
	const settingsSource = read(WEB_DIR + '/views/settings.js');
	const tokenBytesMatch = /MCP_TOKEN_RANDOM_BYTES\s*=\s*(\d+)/.exec(settingsSource);
	assert.ok(tokenBytesMatch, '无法解析 MCP 令牌随机字节数');
	const tokenBytes = Number(tokenBytesMatch[1]);
	const generated = 'ab'.repeat(tokenBytes);
	const mcpConfig = { enabled: true, listen: '192.168.1.1:8787', token_set: true };
	const created = createSettingsEnv({ mcp: mcpConfig });
	const view = created.view;
	view.store = {
		status: { mcp: { running: true, listen: '192.168.1.1:8787', restart_required: false } },
		config: makeSettingsConfig({ mcp: mcpConfig }),
		revision: 1
	};
	let nodes = view.build();
	fillSettingsInputs(view, mcpConfig);
	let text = textOf(nodes);
	assert.ok(text.indexOf('MCP 只读分析') >= 0);
	assert.ok(text.indexOf('监听中：192.168.1.1:8787') >= 0);
	assert.equal(view.mcpTokenInput.value, '', '令牌输入不得回显');
	assert.equal(view.mcpTokenInput.getAttribute('autocomplete'), 'off');
	assert.ok(String(view.mcpTokenInput.getAttribute('placeholder')).indexOf('已设置令牌') >= 0);

	let config = view.collect();
	assert.equal(config.mcp.token, '', '留空提交不应带回旧令牌');
	assert.equal(config.mcp.token_set, true, '留空提交必须保留已设置标记');

	view.store.status.mcp = { running: false, restart_required: true, last_error: 'listen tcp4: bind failed' };
	nodes = view.build();
	fillSettingsInputs(view, mcpConfig);
	text = textOf(nodes);
	assert.ok(text.indexOf('当前未监听') >= 0 && text.indexOf('需重启') >= 0);
	assert.ok(text.indexOf('listen tcp4: bind failed') >= 0);

	const generateButton = findButtonByText(nodes, '生成令牌');
	assert.ok(generateButton, '缺少生成令牌按钮');
	click(generateButton);
	await settle(2);
	const token = view.mcpTokenInput.value;
	assert.match(token, new RegExp('^[0-9a-f]{' + tokenBytes * 2 + '}$'),
		'生成的令牌应为 ' + tokenBytes * 8 + ' 位随机数的十六进制表示');
	assert.equal(token, generated, '生成令牌应使用安全随机字节');
	config = view.collect();
	assert.equal(config.mcp.token, token);
	assert.equal(config.mcp.token_set, false);

	const unmet = createSettingsEnv();
	unmet.view.store = {
		status: {},
		config: makeSettingsConfig({ mcp: { enabled: false, listen: '127.0.0.1:8787', token_set: false } })
	};
	unmet.view.build();
	fillSettingsInputs(unmet.view, { enabled: false, listen: '127.0.0.1:8787' });
	unmet.view.mcpEnabledInput.checked = true;
	assert.throws(function() { unmet.view.collect(); }, /访问令牌/);

	const clearable = createSettingsEnv();
	clearable.view.store = {
		status: {},
		config: makeSettingsConfig({ mcp: { enabled: false, listen: '127.0.0.1:8787', token_set: true } })
	};
	clearable.view.build();
	fillSettingsInputs(clearable.view, { enabled: false, listen: '127.0.0.1:8787' });
	assert.ok(clearable.view.mcpClearTokenInput, '已保存令牌应提供清除选项');
	clearable.view.mcpClearTokenInput.checked = true;
	const cleared = clearable.view.collect();
	assert.equal(cleared.mcp.token, '');
	assert.equal(cleared.mcp.token_set, false);
	clearable.view.mcpEnabledInput.checked = true;
	assert.throws(function() { clearable.view.collect(); }, /访问令牌/, '清除令牌后启用 MCP 应阻止保存');

	const saveOptions = [];
	clearable.env.CP.common.saveConfig = function(store, candidate, options) {
		saveOptions.push({ store: store, candidate: candidate, options: options });
		return Promise.resolve();
	};
	clearable.view.mcpClearTokenInput.checked = false;
	clearable.view.mcpTokenInput.value = token;
	clearable.view.mcpEnabledInput.checked = false;
	await clearable.view.save();
	assert.equal(saveOptions[0].options.successMessage, '设置已保存并应用');
	clearable.view.mcpEnabledInput.checked = true;
	await clearable.view.save();
	assert.match(saveOptions[1].options.successMessage, /MCP 启用或监听地址变更需重启/);
	clearable.view.store.config.mcp.enabled = true;
	clearable.view.mcpListenInput.value = '127.0.0.1:8788';
	await clearable.view.save();
	assert.match(saveOptions[2].options.successMessage, /MCP 启用或监听地址变更需重启/);
	clearable.view.mcpEnabledInput.checked = false;
	await clearable.view.save();
	assert.match(saveOptions[3].options.successMessage, /MCP 启用或监听地址变更需重启/);
});

await test('证书扫码：入口、二维码、有效时间与无登录下载说明', async function() {
	const link = 'http://192.168.1.1:9876/api/certificate/token-value';
	const qrPNG = 'data:image/png;base64,AAAA';
	const env = createViewEnv({
		view: 'overview',
		hostname: '192.168.1.1',
		respond: function(record) {
			if (record.url !== '/api/certificate/qr')
				return Promise.reject(new Error('未预期的请求: ' + record.url));
			return Promise.resolve(jsonResponse(200, {
				url: link,
				qr_png: qrPNG,
				expires_at: '2099-01-01T00:00:00Z'
			}));
		}
	});
	env.CP.session = { authenticated: true, username: 'admin', csrf: 'csrf-test' };
	const modals = stubModal(env, null);
	const view = makeView(env, 'overview');
	const root = view.render({ status: { ca: {} } });
	const button = findButtonByText(root, '扫码下载 CA 根证书');
	assert.ok(button, '概览缺少扫码下载证书入口');
	click(button);
	await settle(6);

	assert.equal(env.fetchCalls.length, 1);
	assert.equal(env.fetchCalls[0].url, '/api/certificate/qr');
	assert.equal(env.fetchCalls[0].init.method, 'POST');
	assert.equal(env.fetchCalls[0].init.headers['X-CSRF-Token'], 'csrf-test');
	assert.deepEqual(env.fetchCalls[0].body, {});
	assert.equal(modals.length, 1);
	assert.equal(modals[0].title, '扫码下载 CA 根证书');
	const modalText = textOf(modals[0].content);
	assert.ok(modalText.indexOf(link) >= 0, '弹窗应显示可复制的下载地址');
	assert.ok(modalText.indexOf('局域网') >= 0 && modalText.indexOf('iOS') >= 0 &&
		modalText.indexOf('Android') >= 0, '弹窗应说明扫码网络前提与平台信任要求');
	assert.ok(modalText.indexOf('到期') >= 0, '弹窗应说明短时有效时间');
	const image = findElement(modals[0].content, function(el) { return el.localName === 'img'; });
	assert.ok(image, '弹窗缺少二维码图像');
	assert.equal(image.getAttribute('src'), qrPNG);
	assert.ok(String(image.getAttribute('alt')).indexOf('二维码') >= 0);

	const settings = createSettingsEnv();
	settings.view.store = {
		status: {},
		config: makeSettingsConfig(),
		revision: 1
	};
	const settingsNodes = settings.view.build();
	assert.ok(findButtonByText(settingsNodes, '扫码下载 CA 根证书'), '设置页缺少扫码下载证书入口');
});

await test('证书扫码：回环地址不申请不可达链接，异常响应不弹二维码', async function() {
	const loopback = createViewEnv({
		view: 'overview',
		hostname: '127.0.0.1',
		respond: function() {
			return Promise.resolve(jsonResponse(200, {
				url: 'http://127.0.0.1:9876/api/certificate/token',
				qr_png: 'data:image/png;base64,AAAA',
				expires_at: '2099-01-01T00:00:00Z'
			}));
		}
	});
	loopback.CP.session = { authenticated: true, username: 'admin', csrf: 'csrf-test' };
	const loopbackModals = stubModal(loopback, null);
	const loopbackNotifications = recordNotifications(loopback);
	const loopbackView = makeView(loopback, 'overview');
	const loopbackRoot = loopbackView.render({ status: { ca: {} } });
	const loopbackButton = findButtonByText(loopbackRoot, '扫码下载 CA 根证书');
	assert.ok(loopbackButton, '概览缺少扫码下载证书入口');
	click(loopbackButton);
	await settle(6);
	assert.equal(loopback.fetchCalls.length, 0, '回环地址不应申请手机无法访问的下载链接');
	assert.equal(loopbackModals.length, 0);
	assert.ok(loopbackNotifications.some(function(item) {
		return item.type === 'error' && item.message.indexOf('局域网') >= 0;
	}), '回环地址应提示改用局域网地址');

	const malformed = createViewEnv({
		view: 'overview',
		respond: function() {
			return Promise.resolve(jsonResponse(200, {
				url: 'http://192.168.1.1:9876/api/certificate/token',
				qr_png: 'not-an-image',
				expires_at: '2099-01-01T00:00:00Z'
			}));
		}
	});
	malformed.CP.session = { authenticated: true, username: 'admin', csrf: 'csrf-test' };
	const malformedModals = stubModal(malformed, null);
	const malformedNotifications = recordNotifications(malformed);
	const malformedView = makeView(malformed, 'overview');
	const malformedRoot = malformedView.render({ status: { ca: {} } });
	const malformedButton = findButtonByText(malformedRoot, '扫码下载 CA 根证书');
	assert.ok(malformedButton, '概览缺少扫码下载证书入口');
	click(malformedButton);
	await settle(6);
	assert.equal(malformedModals.length, 0, '无效二维码响应不应打开弹窗');
	assert.ok(malformedNotifications.some(function(item) { return item.type === 'error'; }));
	assert.equal(malformedButton.disabled, false, '失败后应恢复按钮可用');
});

await test('证书扫码：切页后迟到的二维码响应不打开弹窗', async function() {
	let release = null;
	const env = createViewEnv({
		view: 'overview',
		respond: function() {
			return new Promise(function(resolve) { release = resolve; });
		}
	});
	env.CP.session = { authenticated: true, username: 'admin', csrf: 'csrf-test' };
	const modals = stubModal(env, null);
	const view = makeView(env, 'overview');
	const root = view.render({ status: { ca: {} } });
	const button = findButtonByText(root, '扫码下载 CA 根证书');
	assert.ok(button, '概览缺少扫码下载证书入口');
	click(button);
	await settle(2);
	assert.equal(env.fetchCalls.length, 1);
	env.CP.runtime.resetView();
	release(jsonResponse(200, {
		url: 'http://192.168.1.1:9876/api/certificate/token',
		qr_png: 'data:image/png;base64,AAAA',
		expires_at: '2099-01-01T00:00:00Z'
	}));
	await settle(6);
	assert.equal(modals.length, 0, '已经切页时不得打开旧页面的二维码弹窗');
});

await test('设置页 MCP 接入教程：可用地址、客户端示例、必备动作与状态提示', function() {
	const mcp = { enabled: true, listen: '0.0.0.0:8787', token_set: true };
	const env = createSettingsEnv({ mcp: mcp });
	env.view.store = {
		status: { mcp: { running: true, listen: '0.0.0.0:8787', restart_required: false } },
		config: makeSettingsConfig({ mcp: mcp }),
		revision: 1
	};
	const nodes = env.view.build();
	const text = textOf(nodes);
	const endpoint = 'http://192.168.1.1:8787/mcp';
	const details = findElement(nodes, function(el) { return el.localName === 'details'; });
	assert.ok(details, '设置页应使用折叠式教程');
	assert.equal(details.hasAttribute('open'), false, '教程默认不应展开占用设置页');
	assert.equal(textOf(details.querySelector('summary')).trim(), 'MCP 接入教程');
	assert.ok(text.indexOf('MCP 接入教程') >= 0);
	assert.ok(text.indexOf('Streamable HTTP') >= 0);
	assert.ok(text.indexOf(endpoint) >= 0, '教程应给出可从当前页面推出的 MCP 地址');
	assert.ok(text.indexOf('claude mcp add --transport http capture-proxy ' + endpoint) >= 0);
	assert.ok(text.indexOf('--header "Authorization: Bearer <MCP 令牌>"') >= 0);
	assert.ok(text.indexOf('"mcpServers"') >= 0);
	assert.ok(text.indexOf('"Authorization": "Bearer <MCP 令牌>"') >= 0);
	assert.ok(text.indexOf('flows') >= 0 && text.indexOf('list') >= 0 && text.indexOf('get') >= 0);
	for (const tool of [ 'status', 'devices', 'clients', 'plugins', 'diagnose', 'stats', '六个只读工具' ])
		assert.ok(text.indexOf(tool) >= 0, '教程应说明新增 MCP 工具: ' + tool);
	assert.ok(text.indexOf('目标 IP/端口调用 diagnose') >= 0, '教程验证示例应包含 diagnose');
	assert.ok(text.indexOf('重启') >= 0 && text.indexOf('防火墙') >= 0);
	assert.ok(text.indexOf('/etc/init.d/capture-proxy restart') >= 0, '教程应给出可执行的重启命令');
	assert.ok(text.indexOf('重启后需重新登录') >= 0);
	assert.ok(text.indexOf('只放行该 AI 或隧道来源地址到该 TCP 端口') >= 0, '教程应说明需要限制来源时的防火墙动作');
	assert.ok(text.indexOf('连接方式选择 URL') >= 0 && text.indexOf('测试连接') >= 0,
		'DSH 步骤应使用真实界面字段并提供连接测试');
	assert.ok(text.indexOf('连接成功后应看到上述六个只读工具') >= 0,
		'DSH 连接测试应提示六个只读工具');
	assert.ok(text.indexOf('实验性插件') >= 0, '教程应说明 DSH 连接器默认未启用时的入口');
	assert.ok(text.indexOf('停用 MCP 立即拒绝请求') >= 0 && text.indexOf('不能清空令牌') >= 0,
		'教程应分别说明停用、清除令牌和重启的生效条件');
	assert.ok(text.indexOf('MCP 已停用、监听地址变更后尚未重启') >= 0 &&
		text.indexOf('已保存令牌不会回显') >= 0, '401 排错应覆盖停用、未重启与无法核对令牌');
	assert.ok(text.indexOf('已保存的令牌不会回显') >= 0, '教程应明确已保存令牌不可读取');
	assert.equal(env.view.mcpTokenInput.value, '', '教程不得回显令牌');

	env.view.store.status.mcp = { running: false, restart_required: true, listen: '0.0.0.0:8787' };
	const stoppedText = textOf(env.view.build());
	assert.ok(stoppedText.indexOf('当前未监听') >= 0 && stoppedText.indexOf('重启 manager') >= 0,
		'未监听时教程应提示重启后连接');

	const loopbackEnv = createViewEnv({
		view: 'settings',
		hostname: '127.0.0.1',
		respond: function() { return Promise.resolve(jsonResponse(500, {})); }
	});
	loopbackEnv.view = makeView(loopbackEnv, 'settings');
	loopbackEnv.view.store = {
		status: { mcp: { running: true, listen: '0.0.0.0:8787', restart_required: false } },
		config: makeSettingsConfig({ mcp: mcp }),
		revision: 1
	};
	const loopbackText = textOf(loopbackEnv.view.build());
	assert.ok(loopbackText.indexOf('http://<路由器 LAN IP>:8787/mcp') >= 0,
		'通配监听且页面在回环地址时，教程应要求替换为 LAN IP');
	assert.ok(loopbackText.indexOf('替换') >= 0);

	const ipv6Env = createViewEnv({
		view: 'settings',
		hostname: '[fd00::1]',
		respond: function() { return Promise.resolve(jsonResponse(500, {})); }
	});
	ipv6Env.view = makeView(ipv6Env, 'settings');
	ipv6Env.view.store = {
		status: { mcp: { running: true, listen: '0.0.0.0:8787', restart_required: false } },
		config: makeSettingsConfig({ mcp: mcp }),
		revision: 1
	};
	const ipv6Text = textOf(ipv6Env.view.build());
	assert.ok(ipv6Text.indexOf('http://<路由器 LAN IP>:8787/mcp') >= 0,
		'IPv6 页面主机不能生成 IPv4 监听不可达的地址');
	assert.ok(ipv6Text.indexOf('IPv4 地址') >= 0 && ipv6Text.indexOf('替换') >= 0);
});

await test('MCP 教程复制地址与非安全上下文复制回退', async function() {
	const mcp = { enabled: true, listen: '0.0.0.0:8787', token_set: true };
	const created = createSettingsEnv({ mcp: mcp });
	const env = created.env;
	created.view.store = {
		status: { mcp: { running: true, listen: '0.0.0.0:8787', restart_required: false } },
		config: makeSettingsConfig({ mcp: mcp }),
		revision: 1
	};
	const nodes = created.view.build();
	const clipboardWrites = [];
	env.window.navigator = {
		clipboard: {
			writeText: function(text) {
				clipboardWrites.push(text);
				return Promise.resolve();
			}
		}
	};
	const addressButton = findButtonByText(nodes, '复制地址');
	assert.ok(addressButton, '教程缺少复制地址按钮');
	click(addressButton);
	await settle(4);
	assert.deepEqual(clipboardWrites, [ 'http://192.168.1.1:8787/mcp' ]);
	const commandButton = findButtonByText(nodes, '复制 Claude Code 命令');
	assert.ok(commandButton, '教程缺少复制 Claude Code 命令按钮');
	click(commandButton);
	await settle(4);
	assert.match(clipboardWrites[1], /^claude mcp add --transport http capture-proxy http:\/\/192\.168\.1\.1:8787\/mcp/);
	assert.ok(clipboardWrites[1].indexOf('--header "Authorization: Bearer <MCP 令牌>"') >= 0);
	assert.ok(clipboardWrites[1].indexOf('browser-token') < 0, '复制的命令不得包含已保存令牌');

	env.window.navigator = {};
	let selected = '';
	env.document.execCommand = function(command) {
		if (command !== 'copy')
			return false;
		selected = env.document.selection;
		return selected === 'fallback-copy-text';
	};
	await env.CP.common.copyText('fallback-copy-text');
	assert.equal(selected, 'fallback-copy-text', '无 Clipboard API 时应使用可用的复制回退');
});

await test('插件页：捕获状态以 capture_active 为主并保留配置启用说明', function() {
	const env = createViewEnv({ view: 'plugins' });
	const view = makeView(env, 'plugins');
	view.store = {
		status: {
			build_tags: [],
			plugins: [ { id: 'plugin-a', name: '插件甲', available: true } ],
			devices: [
				{ name: '设备甲', mac: '02:00:00:00:00:01', enabled: true, capture_active: true, ip_san: false, plugins: [] },
				{ name: '设备乙', mac: '02:00:00:00:00:02', enabled: true, capture_active: false, ip_san: false, plugins: [] },
				{ name: '设备丙', mac: '02:00:00:00:00:03', enabled: false, capture_active: false, ip_san: false, plugins: [] }
			]
		},
		config: { devices: [] }
	};
	const nodes = view.build();
	assert.ok(textOf(nodes).indexOf('捕获状态') >= 0);
	function assertState(name, label, enabledText) {
		const row = findRowByText(nodes, name);
		assert.ok(row, '缺少设备行 ' + name);
		const cells = row.childNodes.filter(function(node) { return node.nodeType === 1 && node.localName === 'td'; });
		assert.equal(cells.length, 4);
		const cellText = textOf(cells[1]);
		assert.ok(cellText.indexOf(label) >= 0, name + ' 捕获状态应为 ' + label + '，实际 ' + cellText);
		assert.ok(cellText.indexOf('配置启用：' + enabledText) >= 0, name + ' 配置启用说明错误: ' + cellText);
	}
	assertState('设备甲', '捕获中', '是');
	assertState('设备乙', '未捕获', '是');
	assertState('设备丙', '停用', '否');
});

await test('插件页：协议内容插件目录与可用性', function() {
	const env = createViewEnv({ view: 'plugins' });
	const view = makeView(env, 'plugins');
	view.store = {
		status: {
			build_tags: [ 'plugin_protocol_sse' ],
			plugins: [],
			protocol_plugins: [
				{
					id: 'protocol_sse', name: 'SSE 事件解析', version: '1.0.0', available: true,
					build_tag: 'plugin_protocol_sse', description: '解析 SSE 事件'
				},
				{
					id: 'protocol_ws', name: 'WebSocket 内容解析', version: '1.0.0', available: false,
					build_tag: 'plugin_protocol_ws',
					reason: '当前二进制未编译该插件（需要 build tag plugin_protocol_ws）',
					description: '解析 WebSocket 消息'
				}
			],
			devices: []
		},
		config: { devices: [] }
	};
	const text = textOf(view.build());
	assert.ok(text.indexOf('协议内容插件') >= 0);
	assert.ok(text.indexOf('状态接口未返回 TLS 修复插件信息') >= 0);
	assert.ok(text.indexOf('SSE 事件解析') >= 0);
	assert.ok(text.indexOf('WebSocket 内容解析') >= 0);
	assert.ok(text.indexOf('已编译') >= 0);
	assert.ok(text.indexOf('plugin_protocol_sse') >= 0);
	assert.ok(text.indexOf('当前二进制未编译该插件') >= 0);
	assert.ok(text.indexOf('运行时没有启停') >= 0);
});

await test('概览区分代理与 Web 实际监听，提示重启且不读取业务配置', async function() {
	const env = createViewEnv({
		view: 'overview',
		respond: rpcRespond({
			status: () => ({ result: {
				listen_address: '127.0.0.1',
				web: { running: true, listen: ':0', bound_listen: '[::]:31234', restart_required: true }
			} }),
			get_config: () => ({ result: { config: {} } })
		})
	});
	const view = makeView(env, 'overview');
	const root = view.render(await view.load());
	assert.match(textOf(findRowByText(root, '代理与 DNS')), /127\.0\.0\.1/);
	assert.match(textOf(findRowByText(root, 'Web')), /\[::\]:31234/);
	assert.match(textOf(root), /重启/);
	assert.equal(rpcCalls(env, 'get_config').length, 0);
});

await test('各页面刷新失败保留旧 store 且只提示一次', async function() {
	const pages = [ 'overview', 'devices', 'upstreams', 'settings', 'plugins', 'flows', 'diagnose' ];
	for (const page of pages) {
		const env = createViewEnv({
			view: page,
			respond: function() {
				return Promise.resolve(jsonResponse(500, {
					error: { code: 'internal_error', message: '刷新失败-' + page }
				}));
			}
		});
		const view = makeView(env, page);
		const notifications = recordNotifications(env);
		const originalStore = { marker: page };
		view.store = originalStore;
		if (page === 'flows') {
			view.state = {
				filters: { device_mac: '', host: '', upstream: '', since: '', until: '', limit: 20 },
				offset: 0,
				flows: [],
				lastCount: 0
			};
		}
		await assert.rejects(view.refresh(), function(err) {
			return err.message === '刷新失败-' + page && err.reported === true;
		});
		assert.equal(view.store, originalStore, page + ' 刷新失败不应替换 store');
		const errors = notifications.filter(function(n) {
			return n.type === 'error' && n.message.indexOf('刷新失败-' + page) >= 0;
		});
		assert.equal(errors.length, 1, page + ' 刷新失败应只提示一次');
	}
});

await test('Flows 刷新仅列表失败时保留旧 revision/config', async function() {
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			status: function() { return { result: {} }; },
			get_config: function() { return { result: { revision: 9, config: { revision: 9 } } }; },
			list_flows: function() {
				return { error: { code: 'internal_error', message: '列表加载失败' } };
			}
		})
	});
	const view = makeView(env, 'flows');
	const notifications = recordNotifications(env);
	const originalStore = { revision: 1, config: { revision: 1 }, status: {} };
	view.store = originalStore;
	view.state = { filters: filterState(), offset: 0, flows: [], lastCount: 0 };
	await assert.rejects(view.refresh(), function(err) {
		return err.message === '列表加载失败' && err.reported === true;
	});
	assert.equal(view.store, originalStore, '列表失败不应替换 store');
	assert.equal(originalStore.revision, 1);
	assert.equal(originalStore.config.revision, 1);
	assert.equal(notifications.filter(function(n) {
		return n.type === 'error' && n.message.indexOf('列表加载失败') >= 0;
	}).length, 1, '列表失败应只提示一次');
});

function makeLightFlow(id) {
	return {
		id: id,
		device_mac: '02:00:00:00:00:01',
		protocol: 'http1',
		host_source: 'host',
		host: 'example.com',
		method: 'GET',
		path: '/light',
		status: 200,
		duration_ms: 12,
		request_bytes: 10,
		response_bytes: 20,
		upstream: 'direct',
		started_at: '2026-01-02T03:04:05Z',
		completed_at: '2026-01-02T03:04:06Z',
		error: ''
	};
}

function filterState() {
	return { device_mac: '', host: '', upstream: '', since: '', until: '', limit: FLOW_DEFAULT_LIMIT };
}

await test('Flows 列表按轻量数据加载且不预取详情', async function() {
	const light = makeLightFlow('flow-light-1');
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			status: function() { return { result: { revision: 1 } }; },
			get_config: function() {
				return { result: { revision: 1, config: { devices: [], upstreams: [] } } };
			},
			list_flows: function() { return { result: { flows: [ light ] } }; }
		})
	});
	const view = makeView(env, 'flows');
	const data = await view.load();
	view.render(data);
	const rendered = textOf(view.root);
	assert.ok(rendered.indexOf('example.com') >= 0);
	assert.ok(rendered.indexOf('/light') >= 0);
	assert.equal(rpcCalls(env, 'get_flow').length, 0, '列表加载不应读取详情');
	assert.equal(rpcCalls(env, 'get_flow_content').length, 0);
	const listRecord = rpcCalls(env, 'list_flows')[0];
	assert.equal(listRecord.body.params.offset, 0);
	assert.equal(listRecord.body.params.limit, FLOW_DEFAULT_LIMIT);
});

function flowPage(flows, list = () => ({ result: { flows } })) {
	const env = createViewEnv({ view: 'flows', respond: rpcRespond({ list_flows: list }) });
	const view = makeView(env, 'flows');
	const root = view.render({ status: {}, config: {}, flows });
	return { env, view, root };
}

await test('FLOW-01 组合查询与翻页使用同一组条件，重置清除所有筛选', async function() {
	const { env, root } = flowPage(Array.from({ length: 10 }, (_, index) => makeLightFlow(String(index))));
	for (const [ name, value ] of Object.entries({ keyword: '  /catalog ', method: ' POST ', protocol: 'h2', status: '5xx', limit: '10', host: 'shop.example' })) {
		const field = root.querySelector('[name="' + name + '"]');
		assert.ok(field, '过滤字段 ' + name);
		field.value = value;
	}
	const expected = { keyword: '/catalog', method: 'POST', protocol: 'h2', status: '5xx', host: 'shop.example', limit: 10, offset: 0 };
	click(findButtonByText(root, '查询'));
	await settle();
	assert.deepEqual(rpcCalls(env, 'list_flows').at(-1).body.params, expected);
	click(findButtonByText(root, '下一页'));
	await settle();
	assert.deepEqual(rpcCalls(env, 'list_flows').at(-1).body.params, { ...expected, offset: 10 });
	click(findButtonByText(root, '重置筛选'));
	await settle();
	assert.deepEqual(rpcCalls(env, 'list_flows').at(-1).body.params, { offset: 0, limit: 20 });
	assert.equal(root.querySelector('[name="keyword"]').value, '');
});

await test('FLOW-01 旧查询迟到不覆盖新的筛选结果', async function() {
	let resolveOld;
	const gate = new Promise(resolve => { resolveOld = resolve; });
	const { view, root } = flowPage([], query => query.host === 'old.example' ? gate : { result: { flows: [ makeLightFlow('new') ] } });
	const first = view.queryNow({ ...filterState(), host: 'old.example' }, 0);
	await view.queryNow(filterState(), 0);
	resolveOld({ result: { flows: [] } });
	await first;
	assert.match(textOf(root), /example\.com/);
});

await test('FLOW-01 新查询成功后忽略旧请求的迟到错误', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const { env, view, root } = flowPage([], query => query.host ? gate : { result: { flows: [ makeLightFlow('current') ] } });
	const notices = recordNotifications(env);
	const first = view.queryNow({ ...filterState(), host: 'old.example' }, 0);
	await view.queryNow(filterState(), 0);
	finish({ error: { code: 'internal_error', message: '旧查询出错' } });
	await first;
	assert.equal(notices.length, 0);
	assert.ok(compareBox(root, 'current'));
});

await test('FLOW-02 本页排序不发请求，不丢草稿，不改变原始顺序', function() {
	const sample = [
		{ ...makeLightFlow('a'), path: '/a', duration_ms: 1, response_bytes: 500 },
		{ ...makeLightFlow('b'), path: '/b', duration_ms: 60, status: 503 },
		{ ...makeLightFlow('c'), path: '/c', duration_ms: 3, status: 504 }
	];
	const { env, root } = flowPage(sample);
	root.querySelector('input').value = 'draft';
	for (const [ key, first ] of [ [ 'duration_ms', '/b' ], [ 'response_bytes', '/a' ], [ 'status', '/c' ], [ '', '/a' ] ]) {
		const select = root.querySelector('[name="page_sort"]');
		assert.ok(select, '可选本页排序');
		select.value = key;
		dispatch(select, 'change');
		assert.match(textOf(root.querySelectorAll('tr')[1]), new RegExp(first));
		assert.equal(root.querySelector('input').value, 'draft');
	}
	assert.deepEqual(sample.map(item => item.id), [ 'a', 'b', 'c' ]);
	assert.equal(env.fetchCalls.length, 0);
});

await test('FLOW-02/04 本页统计区分失败与无状态，导出的汇总不含请求内容', function() {
	const flows = Array.from({ length: 20 }, (_, index) => ({ ...makeLightFlow(String(index)), duration_ms: index + 1 }));
	Object.assign(flows[0], { status: 503, error: 'example failure' });
	Object.assign(flows[1], { status: 0, error: 'timeout' });
	flows[2].status = 404;
	const { env, root } = flowPage(flows);
	assert.match(textOf(root), /P95[^0-9]*19 ms/);
	assert.match(textOf(root), /失败[^0-9]*3/);
	let report;
	env.CP.common.downloadText = (name, data) => { assert.match(name, /\.json$/); report = JSON.parse(data); };
	click(findButtonByText(root, '导出本页统计'));
	assert.deepEqual(report, { count: 20, failed: 3, request_bytes: 200, response_bytes: 400,
		mean_ms: 10.5, p95_ms: 19, statuses: { '2xx': 17, '4xx': 1, '5xx': 1, none: 1 } });
	assert.equal(env.fetchCalls.length, 0);
	const emptyRoot = flowPage([]).root;
	assert.equal(findButtonByText(emptyRoot, '导出本页统计').hidden, true, '空页不提供可用的本页导出');
	assert.equal(emptyRoot.querySelectorAll('.cp-flow-detail').length, 0);
});

await test('FLOW-02 非标准状态码单列，不误计为无状态码或失败', function() {
	const { env, root } = flowPage([
		{ ...makeLightFlow('missing'), status: 0 },
		{ ...makeLightFlow('other'), status: 600 }
	]);
	let report;
	env.CP.common.downloadText = (_, data) => { report = JSON.parse(data); };
	click(findButtonByText(root, '导出本页统计'));
	assert.deepEqual(report.statuses, { none: 1, other: 1 });
	assert.equal(report.failed, 0);
	assert.match(textOf(root), /其他状态码 · 1/);
	assert.equal(findRowByText(root, '600').querySelector('.cp-badge-error'), null);
});

await test('FLOW-03 JSON 样本可切换原文且不丢精度、重复键、字符串转义或文本安全性', function() {
	const raw = String.raw` {"id":9007199254740993,"id":1.00,"v":["<em>hi</em>","a,\"b"]} `;
	const { env, view } = flowPage([]);
	view.showDetail({ ...makeLightFlow('example'), response_body_sample: Buffer.from(raw).toString('base64') }, {});
	view.setDetailTab('response', false);
	const body = view.detailHost;
	const button = findButtonByText(body, '格式化 JSON');
	assert.ok(button);
	click(button);
	const formatted = body.querySelectorAll('pre').at(-1).textContent;
	assert.match(formatted, /\n  "id": 9007199254740993,\n  "id": 1\.00/);
	assert.ok(formatted.includes(String.raw`"a,\"b"`));
	assert.equal(body.querySelector('em'), null);
	click(findButtonByText(body, '查看原文'));
	assert.equal(body.querySelectorAll('pre').at(-1).textContent, raw);
});

await test('FLOW-03 残缺或嵌套过深的 JSON 不提供格式化，不影响原文查看', function() {
	const { env, view } = flowPage([]);
	for (const raw of [ '{"value":', '['.repeat(100) + ']'.repeat(100) ]) {
		view.showDetail({ ...makeLightFlow('example'), request_body_sample: Buffer.from(raw).toString('base64') }, {});
		view.setDetailTab('request', false);
		assert.equal(findButtonByText(view.detailHost, '格式化 JSON'), null);
		assert.ok(textOf(view.detailHost).includes(raw));
	}
});

await test('FLOW-05 本页瀑布图按共同时间轴展示并发区间，跳过异常时间', function() {
	const sample = (path, start, end) => ({ ...makeLightFlow(path), path, started_at: start, completed_at: end });
	const start = '2026-01-01T00:00:00.000Z';
	const middle = '2026-01-01T00:00:00.100Z';
	const end = '2026-01-01T00:00:00.400Z';
	const { root } = flowPage([ sample('/later', middle, end), sample('/first', start, end), sample('/invalid', end, start) ]);
	const chart = root.querySelector('.cp-waterfall');
	assert.ok(chart);
	assert.doesNotMatch(textOf(chart), /invalid/);
	assert.match(textOf(chart), /first.*later.*\+100 ms.*300 ms/);
	const bars = chart.querySelectorAll('.cp-interval');
	assert.equal(bars.length, 2);
	assert.equal(bars[1].style.left, '25%');
	assert.equal(bars[1].style.width, '75%');
	const instant = flowPage([ sample('/instant', start, start) ]).root.querySelector('.cp-interval');
	assert.equal(instant.style.left, '0%');
	assert.equal(instant.style.width, '0%');
});

await test('FLOW-05 在同毫秒内按真实起点排序并保留跨毫秒的短区间', function() {
	const sample = (path, start, end) => ({ ...makeLightFlow(path), path, started_at: start, completed_at: end });
	const early = '2026-01-01T00:00:00.000100000Z';
	const late = '2026-01-01T08:00:00.0009+08:00';
	const end = '2026-01-01T00:00:00.001001Z';
	const { root } = flowPage([ sample('/late', late, end), sample('/early', early, end), sample('/invalid', late, early) ]);
	const chart = root.querySelector('.cp-waterfall');
	assert.doesNotMatch(textOf(chart), /invalid/);
	assert.match(textOf(chart), /early.*late.*\+0\.8 ms.*0\.101 ms/);
});

await test('FLOW-06 自动刷新只读取已应用条件的首页，保留草稿，隐藏和离页停止请求', async function() {
	const { env, root } = flowPage([], () => ({ result: { flows: [ makeLightFlow('new') ] } }));
	env.document.body.appendChild(root);
	assert.equal(env.timers.pending().length, 0);
	root.querySelector('[name="method"]').value = 'GET';
	click(findButtonByText(root, '查询'));
	await settle();
	const draft = root.querySelector('[name="keyword"]');
	draft.value = '尚未提交';
	click(findButtonByText(root, '自动刷新'));
	env.document.hidden = true;
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 1);
	env.document.hidden = false;
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 2);
	assert.deepEqual(rpcCalls(env, 'list_flows')[1].body.params, { method: 'GET', offset: 0, limit: 20 });
	assert.equal(root.querySelector('[name="keyword"]').value, '尚未提交');
	env.document.body.removeChild(root);
	env.timers.runAll();
	await settle();
	assert.equal(env.fetchCalls.length, 2);
	assert.equal(env.timers.pending().length, 0);
});

await test('FLOW-06 自动刷新能从空页变为有数据，不重建输入框，可暂停', async function() {
	const { env, root } = flowPage([], () => ({ result: { flows: [ makeLightFlow('new') ] } }));
	env.document.body.appendChild(root);
	const draft = root.querySelector('[name="keyword"]');
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	assert.match(textOf(root), /example\.com/);
	assert.equal(root.querySelector('[name="keyword"]'), draft);
	click(findButtonByText(root, '暂停刷新'));
	env.timers.runAll();
	await settle();
	assert.equal(env.fetchCalls.length, 1);
});

await test('FLOW-06 轮询不重叠，手动暂停后不采用在途响应', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const { env, root } = flowPage([], () => gate);
	env.document.body.appendChild(root);
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	env.timers.runAll();
	assert.equal(env.fetchCalls.length, 1);
	click(findButtonByText(root, '暂停刷新'));
	finish({ result: { flows: [ makeLightFlow('late') ] } });
	await settle();
	assert.doesNotMatch(textOf(root), /example\.com/);
	assert.equal(env.timers.pending().length, 0);
});

await test('FLOW-06 暂停后立即重开仍等待上一请求结束，并丢弃旧结果', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const { env, root } = flowPage([], () => gate);
	env.document.body.appendChild(root);
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	click(findButtonByText(root, '暂停刷新'));
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 1);
	finish({ result: { flows: [ makeLightFlow('late') ] } });
	await settle();
	assert.doesNotMatch(textOf(root), /example\.com/);
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 2);
	assert.match(textOf(root), /example\.com/);
});

await test('FLOW-06 焦点留在表格或打开弹窗时暂缓，离开后恢复轮询', async function() {
	const { env, root } = flowPage([ makeLightFlow('focused') ]);
	env.document.body.appendChild(root);
	click(findButtonByText(root, '自动刷新'));
	root.querySelector('.cp-compare-select').focus();
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 0);
	root.querySelector('[name="keyword"]').focus();
	env.CP.runtime.modal({ title: '测试弹窗' });
	env.timers.runNext();
	await settle();
	assert.equal(env.fetchCalls.length, 0);
	env.CP.runtime.closeModal();
	env.timers.runAll();
	await settle();
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
});

for (const success of [ true, false ]) {
	await test('FLOW-06 退出请求在途不轮询，退出' + (success ? '成功后停止' : '失败后可恢复'), async function() {
		let finish;
		const logout = new Promise(resolve => { finish = resolve; });
		const rpc = rpcRespond({
			status: () => ({ result: {} }), get_config: () => ({ result: { config: {} } }),
			list_flows: () => ({ result: { flows: [] } })
		});
		const env = createViewEnv({ view: 'flows', hash: '#/flows', respond: record => {
			if (record.url === '/api/session')
				return jsonResponse(200, { authenticated: true, username: 'test', csrf_token: 'test' });
			return record.url === '/api/logout' ? logout : rpc(record);
		} });
		const body = env.document.body;
		body.appendChild(env.CP.dom.el('main', { id: 'app' }));
		loadApp(env);
		await settle();
		click(findButtonByText(body, '自动刷新'));
		click(findButtonByText(body, '退出'));
		env.timers.runAll();
		await settle();
		assert.equal(rpcCalls(env, 'list_flows').length, 1);
		finish(jsonResponse(success ? 200 : 500, {}));
		await settle();
		env.timers.runAll();
		await settle();
		assert.equal(rpcCalls(env, 'list_flows').length, success ? 1 : 2);
	});
}

await test('FLOW-06 翻页停止跟随，轮询异常保留结果且只提示一次', async function() {
	const flows = Array.from({ length: 20 }, (_, i) => makeLightFlow(String(i)));
	const { env, root } = flowPage(flows, q => q.offset ? { result: { flows: [] } } : { error: { code: 'internal_error', message: '更新失败' } });
	env.document.body.appendChild(root);
	const notices = recordNotifications(env);
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	assert.match(textOf(root), /example\.com/);
	assert.equal(notices.length, 1);
	assert.equal(env.timers.pending().length, 0);
	click(findButtonByText(root, '自动刷新'));
	click(findButtonByText(root, '下一页'));
	await settle();
	assert.ok(findButtonByText(root, '自动刷新').disabled);
	assert.equal(env.timers.pending().length, 0);
});

function presetPage(storage, username = 'sample', list = () => ({ result: { flows: [] } })) {
	const env = createViewEnv({ view: 'flows', respond: rpcRespond({ list_flows: list }) });
	env.CP.session = { username, csrf: 'must-not-store', authenticated: true };
	env.window.localStorage = storage;
	env.window.navigator = { locks: { request: async (_key, run) => run() } };
	const root = makeView(env, 'flows').render({ status: {}, config: {}, flows: [ makeLightFlow('not-for-storage') ] });
	return { env, root };
}

await test('FLOW-07 保存的草稿能跨页面应用、按用户名隔离、可删除且不保存会话数据', async function() {
	const entries = new Map();
	const storage = { getItem: key => entries.get(key) ?? null, setItem: (key, value) => entries.set(key, value) };
	const { env, root } = presetPage(storage);
	root.querySelector('[name="keyword"]').value = 'products';
	root.querySelector('[name="status"]').value = 'FAILED';
	root.querySelector('[name="preset_name"]').value = '商品异常';
	click(findButtonByText(root, '保存筛选'));
	await settle();
	assert.equal(env.fetchCalls.length, 0);
	assert.equal(entries.size, 1);
	assert.doesNotMatch(JSON.stringify([...entries]), /must-not-store|not-for-storage|example\.com/);
	assert.doesNotMatch(textOf(presetPage(storage, 'another').root), /商品异常/);
	const next = presetPage(storage);
	const select = next.root.querySelector('[name="saved_filter"]');
	assert.match(textOf(select), /商品异常/);
	select.value = '商品异常';
	dispatch(select, 'change');
	click(findButtonByText(next.root, '应用筛选'));
	await settle();
	assert.deepEqual(rpcCalls(next.env, 'list_flows')[0].body.params, { status: 'failed', keyword: 'products', offset: 0, limit: 20 });
	assert.equal(next.root.querySelector('[name="keyword"]').value, 'products');
	stubModal(next.env, true);
	const after = next.root.querySelector('[name="saved_filter"]');
	after.value = '商品异常';
	dispatch(after, 'change');
	click(findButtonByText(next.root, '删除筛选'));
	await settle();
	assert.doesNotMatch(textOf(presetPage(storage).root), /商品异常/);
});

await test('FLOW-07 确认覆盖时保留另一标签页新保存的筛选', async function() {
	let data = '[]';
	const storage = { getItem: () => data, setItem: (_, next) => { data = next; } };
	const { env, root } = presetPage(storage);
	async function save(value) {
		root.querySelector('[name="preset_name"]').value = 'A';
		root.querySelector('[name="keyword"]').value = value;
		click(findButtonByText(root, '保存筛选'));
		await settle();
	}
	await save('first');
	stubModal(env, () => {
		const items = JSON.parse(data);
		data = JSON.stringify(items.concat({ ...items[0], name: 'B' }));
		return true;
	});
	await save('second');
	const items = JSON.parse(data);
	assert.equal(items.find(item => item.name === 'A').filters.keyword, 'second');
	assert.equal(items.find(item => item.name === 'B')?.filters.keyword, 'first');
});

for (const removed of [ false, true ]) {
	await test('FLOW-07 另一标签页' + (removed ? '删除' : '覆盖') + '后不得应用旧条件', async function() {
		let data = '[]';
		const storage = { getItem: () => data, setItem: (_, value) => { data = value; } };
		const { root, env } = presetPage(storage);
		const notices = recordNotifications(env);
		root.querySelector('[name="preset_name"]').value = '订单';
		root.querySelector('[name="keyword"]').value = '/old';
		click(findButtonByText(root, '保存筛选'));
		await settle();
		const items = JSON.parse(data);
		items[0].filters.keyword = '/new';
		data = JSON.stringify(removed ? [] : items);
		click(findButtonByText(root, '应用筛选'));
		await settle();
		assert.deepEqual(rpcCalls(env, 'list_flows').map(call => call.body.params.keyword), removed ? [] : [ '/new' ]);
		if (removed) {
			assert.doesNotMatch(textOf(root.querySelector('[name="saved_filter"]')), /订单/);
			assert.ok(notices.some(n => n.message.includes('不存在') || n.message.includes('已删除')));
		}
	});
}

await test('FLOW-07 本地存储损坏或写入受限不影响正常查询', async function() {
	const storage = { getItem: () => 'broken', setItem: () => { throw new Error('denied'); } };
	const { env, root } = presetPage(storage);
	const notices = recordNotifications(env);
	root.querySelector('[name="preset_name"]').value = '仅测试';
	click(findButtonByText(root, '保存筛选'));
	await settle();
	assert.match(notices[0].message, /浏览器/);
	assert.doesNotMatch(textOf(root.querySelector('[name="saved_filter"]')), /仅测试/);
	click(findButtonByText(root, '查询'));
	await settle();
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
});

await test('FLOW-07 读取有效但写入被拒绝，不虚报保存且仍可查询', async function() {
	let writes = 0;
	const {env, root} = presetPage({getItem: () => '[]', setItem() { writes++; throw new Error('quota'); }});
	const notices = recordNotifications(env);
	root.querySelector('[name="preset_name"]').value = '不应写入';
	await pressFlow(root, '保存筛选');
	assert.equal(writes, 1);
	assert.equal(notices.length, 1);
	assert.match(notices[0].message, /无法写入浏览器/);
	assert.doesNotMatch(textOf(root.querySelector('[name="saved_filter"]')), /不应写入/);
	await pressFlow(root, '查询');
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
});

function flowGate() {
	let resolve;
	const promise = new Promise(done => { resolve = done; });
	return { promise, resolve };
}

async function pressFlow(root, label) {
	const button = findButtonByText(root, label);
	assert.ok(button && !button.disabled, label + ' 应可用');
	click(button);
	await settle();
}

function savedPage(list) {
	let data = '[]';
	const storage = { getItem: () => data, setItem: (_, next) => { data = next; } };
	const page = presetPage(storage, 'sample', list);
	page.env.document.body.appendChild(page.root);
	const field = name => page.root.querySelector(`[name="${name}"]`);
	field('preset_name').value = '订单';
	field('keyword').value = '/orders';
	return { ...page, storage, field, items: () => JSON.parse(data) };
}

await test('FLOW-01 慢查询不替换正在编辑的字段、时间及预设名称', async function() {
	const gate = flowGate();
	const { root, field } = savedPage(() => gate.promise);
	await pressFlow(root, '查询');
	const keyword = field('keyword');
	keyword.value = '/draft';
	keyword.focus();
	field('preset_name').value = '新草稿';
	root.querySelector('[type="datetime-local"]').value = '2026-03-15T11:03';
	gate.resolve({ result: { flows: [ makeLightFlow('result') ] } });
	await settle();
	assert.equal(field('keyword').value, '/draft');
	assert.ok(field('keyword') === keyword && keyword.ownerDocument.activeElement === keyword);
	assert.equal(field('preset_name').value, '新草稿');
	assert.equal(root.querySelector('[type="datetime-local"]').value, '2026-03-15T11:03');
	assert.ok(compareBox(root, 'result'));
});

await test('FLOW-01 按钮去重，回车可让新条件替换在途查询，旧页不能抢占', async function() {
	const old = flowGate();
	const { root, env } = flowPage(Array.from({ length: 20 }, (_, i) => makeLightFlow(String(i))),
		q => q.keyword === 'A' ? old.promise : { result: { flows: [ makeLightFlow('B') ] } });
	const input = root.querySelector('[name="keyword"]');
	input.value = 'A';
	await pressFlow(root, '查询');
	assert.ok(findButtonByText(root, '下一页').disabled && findButtonByText(root, '刷新').disabled);
	await pressFlow(root, '查询');
	input.value = 'B';
	const event = dispatch(root.querySelector('.cp-flow-filters'), 'keydown', { key: 'Enter', target: input });
	assert.ok(event.defaultPrevented);
	await settle();
	old.resolve({ result: { flows: [] } });
	await settle();
	assert.deepEqual(rpcCalls(env, 'list_flows').map(r => r.body.params.keyword), [ 'A', 'B' ]);
	assert.ok(compareBox(root, 'B'));
});

for (const [label, invalidate] of [
	[ '起始时间', root => { root.querySelectorAll('[type="datetime-local"]')[0].validity = { badInput: true, valid: false }; } ],
	[ '结束时间', root => { root.querySelectorAll('[type="datetime-local"]')[1].validity = { badInput: true, valid: false }; } ],
	[ '起始时间', root => { root.querySelector('[type="datetime-local"]').value = '2026-02-30T12:00'; } ],
	[ '起始时间', root => { const [a,b] = root.querySelectorAll('[type="datetime-local"]'); a.value = '2026-02-03T00:00'; b.value = '2026-02-01T00:00'; } ],
	[ '状态', root => { root.querySelector('[name="status"]').value = '5x'; } ],
	[ 'Host', root => { root.querySelector('[name="host"]').value = '*.example'; } ]
]) {
	await test(`FLOW-01/07 无效${label}不查询、不保存或覆盖条件`, async function() {
		const { root, env, field, items } = savedPage();
		await pressFlow(root, '保存筛选');
		const before = items();
		const notices = recordNotifications(env);
		const confirmations = stubModal(env, true);
		field('keyword').value = '/draft';
		invalidate(root);
		for (const name of [ '订单', '新条件' ]) {
			field('preset_name').value = name;
			await pressFlow(root, '保存筛选');
		}
		await pressFlow(root, '查询');
		assert.deepEqual(items(), before);
		assert.equal(confirmations.length, 0);
		assert.equal(rpcCalls(env, 'list_flows').length, 0);
		assert.ok(notices.length === 3 && notices.every(n => n.message.includes(label)));
		assert.equal(field('keyword').value, '/draft');
	});
}

await test('FLOW-07 旧无效状态可回填修正而不发起查询', async function() {
	const { root, env, storage, items, field } = savedPage();
	await pressFlow(root, '保存筛选');
	const entries = items();
	entries[0].filters.status = '600';
	storage.setItem('', JSON.stringify(entries));
	field('keyword').value = '';
	await pressFlow(root, '应用筛选');
	assert.equal(rpcCalls(env, 'list_flows').length, 0);
	assert.equal(field('keyword').value, '/orders');
	assert.equal(field('status').value, '600');
	field('status').value = ' 5XX ';
	await pressFlow(root, '查询');
	assert.equal(rpcCalls(env, 'list_flows')[0].body.params.status, '5xx');
});

await test('FLOW-01 合法的 IDNA punycode 主机名仍可查询和保存', async function() {
	const {root, env} = presetPage({getItem: () => '[]', setItem() {}});
	root.querySelector('[name="host"]').value = 'xn--bcher-kva.example';
	root.querySelector('[name="preset_name"]').value = 'IDNA';
	await pressFlow(root, '查询');
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
	await pressFlow(root, '保存筛选');
	assert.equal(root.querySelector('[name="saved_filter"]').value, 'IDNA');
});

await test('FLOW-01/07 Host 非 ACE 标签的双连字符保留位不查询也不保存', async function() {
	const { root, env, field, items } = savedPage();
	await pressFlow(root, '保存筛选');
	const before = items();
	const notices = recordNotifications(env);
	field('host').value = 'ab--cd.example';
	field('preset_name').value = '保留位';
	await pressFlow(root, '保存筛选');
	await pressFlow(root, '查询');
	assert.deepEqual(items(), before);
	assert.equal(rpcCalls(env, 'list_flows').length, 0);
	assert.ok(notices.length === 2 && notices.every(n => n.message.includes('Host 应为')));
});

await test('FLOW-01/07 Host 原始 IDNA 标签的双连字符保留位不查询也不保存', async function() {
	const { root, env, field, items } = savedPage();
	await pressFlow(root, '保存筛选');
	const before = items();
	const notices = recordNotifications(env);
	field('host').value = 'ab--ü.example';
	field('preset_name').value = '保留位';
	await pressFlow(root, '保存筛选');
	await pressFlow(root, '查询');
	assert.deepEqual(items(), before);
	assert.equal(rpcCalls(env, 'list_flows').length, 0);
	assert.ok(notices.length === 2 && notices.every(n => n.message.includes('Host 应为')));
});

for (const host of [ 'x。ab--ü.example', 'ab－－ü.example', 'ａｂ－－ü.example', 'xn--a' ]) {
	await test(`FLOW-01/07 Host 兼容字符或无效 ACE 转换后的保留位被拒绝：${host}`, async function() {
		const { root, env, field, items } = savedPage();
		await pressFlow(root, '保存筛选');
		const before = items();
		const notices = recordNotifications(env);
		field('host').value = host;
		field('preset_name').value = '保留位';
		await pressFlow(root, '保存筛选');
		await pressFlow(root, '查询');
		assert.deepEqual(items(), before);
		assert.equal(rpcCalls(env, 'list_flows').length, 0);
		assert.ok(notices.length === 2 && notices.every(n => n.message.includes('Host 应为')));
	});
}

await test('FLOW-01 Host 合法的全角名称经转换后仍可查询和保存', async function() {
	const { root, env } = presetPage({getItem: () => '[]', setItem() {}});
	root.querySelector('[name="host"]').value = 'ｂüｃｈｅｒ.example';
	root.querySelector('[name="preset_name"]').value = '全角IDNA';
	await pressFlow(root, '查询');
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
	await pressFlow(root, '保存筛选');
	assert.equal(root.querySelector('[name="saved_filter"]').value, '全角IDNA');
});

for (const host of [ 'xn--hxajbheg2az3al.example', 'παράδειγμα.example', 'xn--mgba3gch31f060k.example' ]) {
	await test(`FLOW-01 Host 合法多字符或连接符 IDNA 仍可查询和保存：${host}`, async function() {
		const { root, env } = presetPage({getItem: () => '[]', setItem() {}});
		root.querySelector('[name="host"]').value = host;
		root.querySelector('[name="preset_name"]').value = '合法IDNA';
		await pressFlow(root, '查询');
		assert.equal(rpcCalls(env, 'list_flows').length, 1);
		await pressFlow(root, '保存筛选');
		assert.equal(root.querySelector('[name="saved_filter"]').value, '合法IDNA');
	});
}

await test('FLOW-07 列表重绘后再确认删除，当前页不再显示旧项', async function() {
	const list = flowGate();
	const { root, env, items, field } = savedPage(() => list.promise);
	await pressFlow(root, '保存筛选');
	await pressFlow(root, '查询');
	await pressFlow(root, '删除筛选');
	list.resolve({ result: { flows: [] } });
	await settle();
	await pressFlow(env.document.body, '删除');
	assert.deepEqual(items(), []);
	assert.doesNotMatch(textOf(field('saved_filter')), /订单/);
	assert.match(textOf(root), /常用筛选（0）/);
	assert.ok(findButtonByText(root, '应用筛选').disabled);
});

for (const action of [ '删除筛选', '保存筛选' ]) {
	await test(`FLOW-07 确认${action}时不得抹掉其他标签页的同名新版`, async function() {
		const { root, env, field, items, storage } = savedPage();
		await pressFlow(root, '保存筛选');
		const notices = recordNotifications(env);
		field('preset_name').value = '订单';
		field('keyword').value = '/draft';
		stubModal(env, () => {
			const entries = items();
			entries[0].filters.keyword = '/new';
			storage.setItem('', JSON.stringify(entries));
			return true;
		});
		await pressFlow(root, action);
		assert.equal(items()[0]?.filters.keyword, '/new');
		assert.equal(field('keyword').value, '/draft');
		assert.ok(notices.some(n => /变更|更新|修改|变化/.test(n.message)));
	});
}

await test('FLOW-07 不把存储读取失败当成可覆盖的空列表', async function() {
	const { root, storage, field, items } = savedPage();
	await pressFlow(root, '保存筛选');
	storage.getItem = () => { throw new Error('read failed'); };
	field('preset_name').value = '新条件';
	await pressFlow(root, '保存筛选');
	assert.deepEqual(items().map(item => item.name), [ '订单' ]);
});

await test('FLOW-07 无 Web Locks 时也须取得跨标签写入权，不可静默无锁写入', async function() {
	const { root, env, items } = savedPage();
	const notices = recordNotifications(env);
	env.window.navigator = {};
	env.window.indexedDB = { open() { throw new Error('不可用'); } };
	await pressFlow(root, '保存筛选');
	assert.equal(items().length, 0);
	assert.ok(notices.some(n => n.type === 'error' && n.message.includes('浏览器')));
	await pressFlow(root, '查询');
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
});

await test('FLOW-07 两个页面同时保存不同名，串行写入不丢记录', async function() {
	let data = '[]', queue = Promise.resolve();
	const lockKeys = [];
	const storage = {getItem: () => data, setItem: (_, value) => { data = value; }};
	const locks = { request(key, run) { lockKeys.push(key); return queue = queue.then(run); } };
	for (const label of ['A', 'B']) {
		const {root, env} = presetPage(storage);
		env.window.navigator = { locks };
		root.querySelector('[name="preset_name"]').value = label;
		click(findButtonByText(root, '保存筛选'));
	}
	await settle();
	assert.equal(lockKeys.length, 2);
	assert.equal(lockKeys[0], lockKeys[1]);
	assert.deepEqual(JSON.parse(data).map(x => x.name), ['A', 'B']);
});

await test('FLOW-07 应用新预设可抢占前一个慢请求，改为空选项后不可再应用', async function() {
	const first = flowGate();
	const {root, env, field} = savedPage(q => q.keyword === '/orders' ? first.promise : {result: {flows: [makeLightFlow('latest')]}});
	await pressFlow(root, '保存筛选');
	field('preset_name').value = 'B';
	field('keyword').value = 'B';
	await pressFlow(root, '保存筛选');
	for (const label of ['订单','B','']) {
		field('saved_filter').value = label;
		dispatch(field('saved_filter'), 'change');
		if (label) await pressFlow(root, '应用筛选');
	}
	first.resolve({result: {flows: []}});
	await settle();
	assert.deepEqual(rpcCalls(env, 'list_flows').map(r => r.body.params.keyword), ['/orders', 'B']);
	assert.ok(compareBox(root, 'latest') && findButtonByText(root, '应用筛选').disabled);
});

const validSnapshot = { count: 777, failed: 0, request_bytes: 123, response_bytes: 321, mean_ms: null, max_ms: null, statuses: { '2xx': 777 } };

function statsPage(handler) {
	const flows = [ makeLightFlow('current') ];
	const env = createViewEnv({ view: 'flows', respond: rpcRespond({ list_flows: () => ({ result: { flows } }), flow_stats: handler }) });
	const root = makeView(env, 'flows').render({ status: {}, config: {}, flows });
	env.document.body.appendChild(root);
	return { env, root };
}

await test('FLOW-08 跨页快照仅使用已提交条件，不自动重算，查询重置时清除', async function() {
	const result = { count: 128, failed: 9, request_bytes: 256, response_bytes: 512, statuses: { '2xx': 119, '4xx': 9 }, mean_ms: 24.5, max_ms: 780 };
	const { env, root } = statsPage(() => ({ result }));
	root.querySelector('[name="keyword"]').value = '/test';
	click(findButtonByText(root, '查询'));
	await settle();
	root.querySelector('[name="keyword"]').value = '/draft';
	assert.equal(rpcCalls(env, 'flow_stats').length, 0);
	click(findButtonByText(root, '全部匹配统计'));
	await settle();
	assert.deepEqual(rpcCalls(env, 'flow_stats')[0].body.params, { keyword: '/test' });
	const panel = root.querySelector('.cp-flow-snapshot');
	assert.match(textOf(panel), /全部匹配[^0-9]*128.*最长耗时[^0-9]*780 ms/);
	assert.doesNotMatch(textOf(panel), /P95/);
	assert.match(textOf(root), /本页请求[^0-9]*1\D/);
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle();
	assert.equal(rpcCalls(env, 'flow_stats').length, 1);
	click(findButtonByText(root, '重置筛选'));
	await settle();
	assert.doesNotMatch(textOf(root), /780 ms/);
});

await test('FLOW-08 旧筛选统计迟到不覆盖新查询，请求期间不允许重复点击', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const { env, root } = statsPage(() => gate);
	const button = findButtonByText(root, '全部匹配统计');
	click(button);
	await settle();
	assert.ok(button.disabled);
	click(findButtonByText(root, '重置筛选'));
	await settle();
	finish({ result: validSnapshot });
	await settle();
	assert.doesNotMatch(textOf(root), /777/);
	assert.equal(rpcCalls(env, 'flow_stats').length, 1);
});

await test('FLOW-08 本页平均值和跨页统计均按十分位四舍五入', function() {
	const flows = Array.from({ length: 20 }, (_, i) => ({ ...makeLightFlow(String(i)), duration_ms: i === 0 ? 4 : 1 }));
	assert.match(textOf(flowPage(flows).root), /平均耗时1\.2 ms/);
});

await test('FLOW-08 空结果快照展示零条及缺失耗时', async function() {
	const { root } = statsPage(() => ({ result: { count: 0, failed: 0, mean_ms: null, max_ms: null, request_bytes: 0, response_bytes: 0, statuses: {} } }));
	click(findButtonByText(root, '全部匹配统计'));
	await settle();
	assert.match(textOf(root.querySelector('.cp-flow-snapshot')), /全部匹配[^0-9]*0.*平均耗时—最长耗时—/);
});

function comparePage(flows, handlers) {
	const listed = flows.map(flow => ({
		...makeLightFlow(flow.id),
		method: flow.method || 'GET',
		path: flow.path || '/light',
		status: flow.status == null ? 200 : flow.status
	}));
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond(Object.assign({
			list_flows: () => ({ result: { flows: listed } }),
			get_flow: params => {
				const flow = flows.find(item => item.id === params.id);
				return flow ? { result: { flow } } : { error: { code: 'not_found', message: 'flow 不存在' } };
			}
		}, handlers || {}))
	});
	const view = makeView(env, 'flows');
	const root = view.render({ status: {}, config: {}, flows: listed });
	env.document.body.appendChild(root);
	return { env, root, view };
}

function compareBoxes(root) {
	return findElements(root, el => el.localName === 'input' && el.classList.contains('cp-compare-select'));
}

function compareBox(root, id) {
	return compareBoxes(root).find(box => box.value === id);
}

function checkCompare(root, id) {
	const box = compareBox(root, id);
	box.checked = true;
	dispatch(box, 'change');
}

await test('FLOW-09 勾选两条请求后读取详情并展示基本信息与头部正文差异', async function() {
	const a = {
		...makeLightFlow('cmp-a'),
		method: 'POST',
		path: '/orders',
		status: 503,
		duration_ms: 30,
		request_bytes: 12,
		response_bytes: 30,
		request_headers: { 'X-Test': [ 'old' ], 'Content-Type': [ 'application/json' ] },
		response_headers: { 'Content-Type': [ 'application/json' ] },
		request_body_sample: Buffer.from('{"id":1,"name":"old"}').toString('base64'),
		response_body_sample: Buffer.from('{"ok":false}').toString('base64')
	};
	const b = {
		...a,
		id: 'cmp-b',
		status: 200,
		duration_ms: 15,
		response_bytes: 31,
		request_headers: { 'X-Test': [ 'new' ], 'Content-Type': [ 'application/json' ] },
		request_body_sample: Buffer.from('{"id":1,"name":"new"}').toString('base64'),
		response_body_sample: Buffer.from('{"ok":true}').toString('base64')
	};
	const { env, root } = comparePage([ a, b ]);
	const notices = recordNotifications(env);
	const modals = stubModal(env, null);
	assert.equal(findButtonByText(root, '对比所选（0/2）').disabled, true);
	assert.equal(findButtonByText(root, '清除选择').disabled, true);
	checkCompare(root, 'cmp-a');
	assert.equal(findButtonByText(root, '对比所选（1/2）').disabled, true);
	checkCompare(root, 'cmp-b');
	assert.ok(compareBox(root, 'cmp-a').getAttribute('aria-label').includes('cmp-a'));
	assert.ok(compareBox(root, 'cmp-b').getAttribute('aria-label').includes('cmp-b'));
	const button = findButtonByText(root, '对比所选（2/2）');
	assert.equal(button.disabled, false);
	click(button);
	await settle(3);
	assert.deepEqual(rpcCalls(env, 'get_flow').map(record => record.body.params.id).sort(), [ 'cmp-a', 'cmp-b' ]);
	assert.equal(rpcCalls(env, 'get_flow_content').length, 0);
	assert.equal(notices.length, 0);
	assert.equal(modals.length, 1);
	assert.equal(modals[0].title, '请求对比');
	const content = modals[0].content;
	const text = textOf(content);
	assert.match(text, /基本信息/);
	assert.match(text, /状态: 503/);
	assert.match(text, /状态: 200/);
	assert.match(text, /耗时: 30 ms/);
	assert.match(text, /耗时: 15 ms/);
	const removed = findElements(content, el => el.classList.contains('cp-diff-del')).map(textOf);
	const added = findElements(content, el => el.classList.contains('cp-diff-add')).map(textOf);
	assert.ok(removed.some(line => line.includes('X-Test: old')));
	assert.ok(added.some(line => line.includes('X-Test: new')));
	assert.ok(removed.some(line => line.includes('"name": "old"')));
	assert.ok(added.some(line => line.includes('"name": "new"')));
	assert.ok(text.includes('请求正文样本'));
	assert.ok(text.includes('对比范围'));
});

await test('FLOW-09 最多选择两条，可清除选择且新查询清空选择', async function() {
	const { env, root } = comparePage([ makeLightFlow('a'), makeLightFlow('b'), makeLightFlow('c') ]);
	const notices = recordNotifications(env);
	stubModal(env, null);
	checkCompare(root, 'a');
	checkCompare(root, 'b');
	const third = compareBox(root, 'c');
	third.checked = true;
	dispatch(third, 'change');
	assert.equal(third.checked, false);
	assert.equal(notices.length, 1);
	assert.ok(findButtonByText(root, '对比所选（2/2）'));
	click(findButtonByText(root, '清除选择'));
	assert.deepEqual(compareBoxes(root).map(box => box.checked), [ false, false, false ]);
	assert.equal(findButtonByText(root, '对比所选（0/2）').disabled, true);
	checkCompare(root, 'a');
	checkCompare(root, 'b');
	click(findButtonByText(root, '查询'));
	await settle(3);
	assert.deepEqual(compareBoxes(root).map(box => box.checked), [ false, false, false ]);
	assert.equal(findButtonByText(root, '对比所选（0/2）').disabled, true);
	assert.equal(rpcCalls(env, 'get_flow').length, 0);
	let finishList;
	const pendingList = new Promise(resolve => { finishList = resolve; });
	const delayed = comparePage([ makeLightFlow('a'), makeLightFlow('b') ], { list_flows: () => pendingList });
	checkCompare(delayed.root, 'a');
	checkCompare(delayed.root, 'b');
	click(findButtonByText(delayed.root, '查询'));
	await settle();
	assert.deepEqual(compareBoxes(delayed.root).map(box => box.checked), [ false, false ]);
	assert.equal(findButtonByText(delayed.root, '对比所选（0/2）').disabled, true);
	finishList({ result: { flows: [ makeLightFlow('a'), makeLightFlow('b') ] } });
	await settle(3);
	assert.equal(rpcCalls(delayed.env, 'get_flow').length, 0);
});

for (const operation of [ '查询', '下一页', '刷新' ]) {
	await test(`FLOW-09 ${operation}在途不能重选旧行，成功后只能对比新列表`, async function() {
		let finish;
		const gate = new Promise(resolve => { finish = resolve; });
		const old = Array.from({ length: FLOW_DEFAULT_LIMIT }, (_, index) => makeLightFlow('old-' + index));
		const rows = [ makeLightFlow('next-a'), makeLightFlow('next-b') ];
		const { root, env } = comparePage(old, {
			list_flows: () => gate, status: () => ({ result: {} }), get_config: () => ({ result: { config: {} } }),
			get_flow: ({ id }) => ({ result: { flow: rows.find(row => row.id === id) } })
		});
		click(findButtonByText(root, operation));
		await settle();
		const disabled = compareBoxes(root).every(box => box.disabled);
		checkCompare(root, 'old-0');
		checkCompare(root, 'old-1');
		finish({ result: { flows: rows } });
		await settle();
		assert.ok(findButtonByText(root, '对比所选（0/2）')?.disabled, '不能带入不可见的旧请求');
		assert.ok(disabled, '等待期间禁用旧行');
		checkCompare(root, 'next-a');
		checkCompare(root, 'next-b');
		click(findButtonByText(root, '对比所选（2/2）'));
		await settle();
		assert.deepEqual(rpcCalls(env, 'get_flow').map(call => call.body.params.id), [ 'next-a', 'next-b' ]);
	});
}

await test('FLOW-08 切换查询显示忙态，失败后恢复原列表操作和快照', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const { root, env } = comparePage([ makeLightFlow('old') ], {
		list_flows: () => gate, flow_stats: () => ({ result: validSnapshot })
	});
	recordNotifications(env);
	click(findButtonByText(root, '全部匹配统计'));
	await settle();
	click(findButtonByText(root, '查询'));
	await settle();
	assert.match(textOf(root), /正在加载|查询中/);
	assert.ok(findButtonByText(root, '全部匹配统计').disabled);
	assert.ok(root.querySelector('.cp-flow-snapshot').hidden);
	finish({ error: { code: 'internal_error', message: '查询失败' } });
	await settle();
	assert.equal(compareBox(root, 'old').disabled, false);
	assert.equal(findButtonByText(root, '全部匹配统计').disabled, false);
	assert.equal(root.querySelector('.cp-flow-snapshot').hidden, false);
	assert.match(textOf(root.querySelector('.cp-flow-snapshot')), /777/);
});

for (const later of [ '详情', '对比', '清空确认' ]) {
	await test(`FLOW-09 旧响应不能替换后开的${later}弹窗`, async function() {
		let finish;
		const gate = new Promise(resolve => { finish = resolve; });
		const a = makeLightFlow('a'), b = makeLightFlow('b');
		let count = 0;
		const { env, root } = comparePage([ a, b ], {
			get_flow: async ({ id }) => {
				if (++count <= (later === '对比' ? 1 : 2))
					await gate;
				return { result: { flow: id === 'a' ? a : b } };
			},
			get_flow_content: () => ({ result: { protocol_content: [] } })
		});
		checkCompare(root, 'a');
		checkCompare(root, 'b');
		const compare = findButtonByText(root, '对比所选（2/2）');
		const detail = findDetailButtons(root)[0];
		click(later === '对比' ? detail : compare);
		await settle();
		click(later === '清空确认' ? findButtonByText(root, '清空全部 Flows') : later === '详情' ? detail : compare);
		await settle();
		let title = null;
		if (later === '详情') {
			const panel = root.querySelector('.cp-flow-inspector');
			assert.equal(panel.hidden, false, '详情应在列表旁内联展示');
			assert.match(textOf(panel), /Flow 详情/);
			assert.match(textOf(panel), /example\.com/);
			assert.equal(env.document.querySelector('.cp-modal-title'), null);
		} else {
			title = env.document.querySelector('.cp-modal-title');
			assert.equal(textOf(title), { '对比': '请求对比', '清空确认': '清空 Flows' }[later]);
		}
		finish();
		await settle();
		if (later === '详情') {
			assert.equal(env.document.querySelector('.cp-modal-title'), null);
			assert.equal(root.querySelector('.cp-flow-inspector').hidden, false);
			assert.match(textOf(root.querySelector('.cp-flow-inspector')), /Flow 详情/);
		} else {
			assert.equal(textOf(env.document.querySelector('.cp-modal-title')), textOf(title));
		}
		if (later === '对比') {
			const inspector = root.querySelector('.cp-flow-inspector');
			assert.equal(inspector.hidden, false);
			assert.equal(textOf(inspector).includes('正在读取详情'), false,
				'详情响应到达后不应让检查器卡在加载态');
		}
		assert.equal(rpcCalls(env, 'clear_flows').length, 0);
	});
}

await test('详情读取在途时打开清空确认，详情到达后不残留加载态', async function() {
	let finish;
	const gate = new Promise(resolve => { finish = resolve; });
	const flow = makeLightFlow('detail-clear');
	const { env, root, view } = comparePage([ flow ], {
		get_flow: async () => {
			await gate;
			return { result: { flow } };
		},
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	click(findDetailButtons(root)[0]);
	await settle();
	assert.ok(textOf(view.detailHost).includes('正在读取详情'));
	click(findButtonByText(root, '清空全部 Flows'));
	await settle();
	assert.equal(textOf(env.document.querySelector('.cp-modal-title')), '清空 Flows');
	finish();
	await settle(3);
	assert.equal(textOf(env.document.querySelector('.cp-modal-title')), '清空 Flows');
	assert.equal(view.detailHost.hidden, false);
	assert.equal(textOf(view.detailHost).includes('正在读取详情'), false,
		'详情响应到达后不应让检查器卡在加载态');
	assert.match(textOf(view.detailHost), /Flow 详情/);
});

await test('FLOW-08 清空成功但重读失败时不恢复旧行、导出、选择及快照，可重新查询', async function() {
	let attempts = 0;
	const { root, env } = comparePage([makeLightFlow('old')], {
		flow_stats: () => ({ result: validSnapshot }),
		clear_flows: () => ({ result: { cleared: true } }),
		list_flows: () => ++attempts === 1 ? { error: { code: 'internal_error', message: '重新读取失败' } } : { result: { flows: [ makeLightFlow('new') ] } }
	});
	stubModal(env, true);
	const notices = recordNotifications(env);
	await pressFlow(root, '全部匹配统计');
	checkCompare(root, 'old');
	await pressFlow(root, '清空全部 Flows');
	assert.equal(compareBoxes(root).length, 0);
	assert.equal(findDetailButtons(root).length, 0, '清空后不应保留详情按钮');
	assert.equal(root.querySelector('.cp-flow-download').hidden, true, '清空后隐藏本页导出');
	assert.equal(root.querySelector('.cp-flow-table'), null, '清空后不保留旧记录表');
	assert.doesNotMatch(textOf(root), /777/);
	assert.equal(notices.filter(n => n.message.includes('重新读取失败')).length, 1);
	await pressFlow(root, '查询');
	assert.ok(compareBox(root, 'new'));
});

for (const success of [ true, false ]) {
	await test(`FLOW-08 清空${success ? '成功' : '失败'}期间串行执行最后一次新查询`, async function() {
		const clear = flowGate();
		const { root, env } = comparePage([makeLightFlow('old')], {
			clear_flows: () => clear.promise,
			list_flows: q => ({ result: { flows: [ makeLightFlow(q.keyword || 'wrong') ] } })
		});
		stubModal(env, true);
		recordNotifications(env);
		await pressFlow(root, '清空全部 Flows');
		assert.ok(root.querySelector('.cp-flow-detail').disabled && root.querySelector('.cp-flow-download').disabled);
		assert.ok(findButtonByText(root, '全部匹配统计').disabled);
		for (const keyword of [ 'B', 'C' ]) {
			root.querySelector('[name="keyword"]').value = keyword;
			await pressFlow(root, '查询');
		}
		assert.equal(rpcCalls(env, 'list_flows').length, 0);
		clear.resolve(success ? { result: { cleared: true } } : { error: { code: 'internal_error', message: '清空失败' } });
		await settle(3);
		assert.deepEqual(rpcCalls(env, 'list_flows').map(r => r.body.params.keyword), [ 'C' ]);
		assert.ok(compareBox(root, 'C'));
	});
}

await test('FLOW-08 清空失败保留有效结果和快照，缺失成功标记不能冒充成功', async function() {
	const { root, env } = comparePage([makeLightFlow('old')], {
		flow_stats: () => ({ result: validSnapshot }), clear_flows: () => ({ result: {} })
	});
	stubModal(env, true);
	const notices = recordNotifications(env);
	await pressFlow(root, '全部匹配统计');
	await pressFlow(root, '清空全部 Flows');
	assert.equal(rpcCalls(env, 'list_flows').length, 0);
	assert.ok(compareBox(root, 'old') && !compareBox(root, 'old').disabled);
	assert.match(textOf(root), /777/);
	assert.ok(notices.some(n => n.type === 'error'));
});

for (const delayed of [ 'list_flows', 'flow_stats' ]) {
	await test(`FLOW-08 清空后忽略迟到的 ${delayed}`, async function() {
		const late = flowGate();
		let count = 0;
		const { root, env } = comparePage([makeLightFlow('old')], {
			clear_flows: () => ({ result: { cleared: true } }), flow_stats: () => late.promise,
			list_flows: () => delayed === 'list_flows' && !count++ ? late.promise : { result: { flows: [] } }
		});
		stubModal(env, true);
		await pressFlow(root, delayed === 'list_flows' ? '查询' : '全部匹配统计');
		await pressFlow(root, '清空全部 Flows');
		late.resolve({ result: { flows: [makeLightFlow('late')], ...validSnapshot } });
		await settle();
		assert.equal(compareBoxes(root).length, 0);
		assert.doesNotMatch(textOf(root), /777/);
	});
}

await test('FLOW-10 清空后重读被新查询取代时，不等待失效响应解锁', async function() {
	const late = flowGate();
	const { root, env } = comparePage([makeLightFlow('old')], {
		clear_flows: () => ({result: {cleared: true}}),
		list_flows: query => query.keyword ? {result: {flows: [makeLightFlow('current')]}} : late.promise
	});
	stubModal(env, true);
	await pressFlow(root, '清空全部 Flows');
	assert.equal(compareBoxes(root).length, 0);
	root.querySelector('[name="keyword"]').value = 'B';
	await pressFlow(root, '查询');
	assert.ok(!findButtonByText(root, '清空全部 Flows').disabled);
	late.resolve({ result: {flows: []} });
	await settle();
	assert.ok(compareBox(root, 'current'));
});

await test('FLOW-10 切出再进时先等待清空，只有最后的页面读取新结果', async function() {
	const pending = flowGate();
	const { root, env } = comparePage([makeLightFlow('old')], {
		clear_flows: () => pending.promise, status: () => ({result: {}}), get_config: () => ({ result: {config: {}} }),
		list_flows: () => ({result: {flows: []}})
	});
	stubModal(env, true);
	await pressFlow(root, '清空全部 Flows');
	env.CP.runtime.resetView();
	const obsolete = makeView(env, 'flows').load();
	env.CP.runtime.resetView();
	const current = makeView(env, 'flows').load();
	await settle();
	assert.equal(rpcCalls(env, 'list_flows').length, 0);
	pending.resolve({result: {cleared: true}});
	await obsolete;
	assert.deepEqual((await current).flows, []);
	assert.equal(rpcCalls(env, 'list_flows').length, 1);
});

await test('FLOW-08 拒绝不完整的跨页统计，保留上一份有效快照', async function() {
	let count = 0;
	const {root, env} = statsPage(() => ({result: count++ ? {count: 30, statuses: {}} : validSnapshot}));
	const notices = recordNotifications(env);
	await pressFlow(root, '全部匹配统计');
	await pressFlow(root, '全部匹配统计');
	assert.match(textOf(root.querySelector('.cp-flow-snapshot')), /777/);
	assert.equal(notices.filter(n => n.type === 'error').length, 1);
});

await test('FLOW-01 缺失列表或错误数值不可提交为新结果', async function() {
	for (const result of [null, {}, {flows: [{...makeLightFlow('bad'), request_bytes: '10'}]}]) {
		const {root, env} = comparePage([makeLightFlow('old')], {list_flows: () => ({result}), flow_stats: () => ({result: validSnapshot})});
		recordNotifications(env);
		root.querySelector('[name="keyword"]').value = 'new';
		await pressFlow(root, '查询');
		assert.ok(compareBox(root, 'old'));
		await pressFlow(root, '全部匹配统计');
		assert.deepEqual(rpcCalls(env, 'flow_stats')[0].body.params, {});
	}
});

for (const action of ['详情', '对比所选（2/2）']) {
	await test(`FLOW-09 ${action}拒绝不匹配的详情 ID`, async function() {
		const {root, env} = comparePage([makeLightFlow('a'), makeLightFlow('b')], {
			get_flow: () => ({result: {flow: makeLightFlow('other')}}), get_flow_content: () => ({result: {}})
		});
		const notices = recordNotifications(env);
		checkCompare(root, 'a'); checkCompare(root, 'b');
		await pressFlow(root, action);
		assert.equal(notices.filter(n => n.type === 'error').length, 1);
		assert.ok(!env.document.querySelector('.cp-modal-body'));
	});
}

await test('FLOW-09 同名历史上游未知时不假定为代理', async function() {
	const { root, env } = comparePage([
		{ ...makeLightFlow('a'), upstream: '代理甲' },
		{ ...makeLightFlow('b'), upstream: '代理甲', upstream_kind: 'proxy' }
	]);
	checkCompare(root, 'a'); checkCompare(root, 'b');
	await pressFlow(root, '对比所选（2/2）');
	const info = env.document.querySelector('.cp-diff-section');
	assert.match(textOf(info.querySelector('.cp-diff-del')), /未记录出站类型/);
	assert.match(textOf(info.querySelector('.cp-diff-add')), /代理：代理甲/);
});

for (const name of [ '直连', 'direct' ]) {
	await test(`FLOW-09 上游代理名 ${name} 不等于回退直连`, async function() {
		const { root, env } = comparePage([
			{ ...makeLightFlow('a'), route_id: 'same', upstream_kind: 'direct' },
			{ ...makeLightFlow('b'), route_id: 'same', upstream: name, upstream_kind: 'proxy' }
		]);
		checkCompare(root, 'a'); checkCompare(root, 'b');
		await pressFlow(root, '对比所选（2/2）');
		const info = env.document.querySelector('.cp-diff-section');
		assert.match(textOf(info.querySelector('summary')), /\+1 \/ -1/);
		assert.match(textOf(info.querySelector('.cp-diff-del')), /直连/);
		assert.ok(textOf(info.querySelector('.cp-diff-add')).includes('代理：' + name));
	});
}

for (const compare of [true, false]) {
	await test(`FLOW-09 ${compare ? '对比' : '详情'}关闭后仍能归焦到触发按钮`, async function() {
		const { root, env } = comparePage([makeLightFlow('a'), makeLightFlow('b')], { get_flow_content: () => ({ result: {} }) });
		checkCompare(root, 'a'); checkCompare(root, 'b');
		const trigger = compare ? findButtonByText(root, '对比所选（2/2）') : root.querySelector('.cp-flow-detail');
		trigger.focus();
		click(trigger);
		if (trigger.disabled) env.document.body.focus();
		await settle();
		if (compare) {
			assert.ok(env.document.querySelector('.cp-modal-body'));
			dispatchDocument(env.document, 'keydown', { key: 'Escape' });
			env.timers.runAll();
		} else {
			assert.equal(root.querySelector('.cp-flow-inspector').hidden, false);
			assert.equal(trigger.disabled, false, '加载详情不应禁用触发按钮');
			assert.equal(env.document.activeElement, trigger, '详情加载期间焦点应留在触发按钮');
			dispatchDocument(env.document, 'keydown', { key: 'Escape' });
			await settle();
			assert.equal(root.querySelector('.cp-flow-inspector').hidden, true);
		}
		assert.ok(env.document.activeElement === trigger);
	});
}

async function compareSamples(left, right) {
	const sample = (id, value) => ({ ...makeLightFlow(id), request_body_sample: value == null ? null : Buffer.from(value).toString('base64') });
	const { root, env } = comparePage([ sample('a', left), sample('b', right) ]);
	checkCompare(root, 'a');
	checkCompare(root, 'b');
	click(findButtonByText(root, '对比所选（2/2）'));
	await settle();
	const body = env.document.querySelector('.cp-modal-body');
	return { document: env.document, body, section: body.querySelectorAll('.cp-diff-section')[3] };
}

await test('FLOW-09 一侧带 BOM 仍按 JSON 字段对比', async function() {
	const { section } = await compareSamples('\uFEFF{"x":1,"b":2}', '{"x":1,"b":3}');
	assert.match(textOf(section), /带 BOM/);
	assert.match(textOf(section), /-   "b": 2/);
	assert.match(textOf(section), /\+   "b": 3/);
});

await test('FLOW-09 插入短行后仍可定位长行中部和末尾差异', async function() {
	const prefix = 'head' + 'p'.repeat(2500), suffix = 's'.repeat(2500) + 'tail';
	const { section } = await compareSamples(prefix + 'before' + suffix, 'intro\n' + prefix + 'after' + suffix);
	for (const word of [ 'head', 'before', 'after', 'tail', 'intro' ])
		assert.ok(textOf(section).includes(word), word);
	const tail = await compareSamples(prefix + 'old', 'intro\n' + prefix + 'new');
	assert.match(textOf(tail.section), /old/);
	assert.match(textOf(tail.section), /new/);
});

await test('FLOW-09 预览窗口交界处不丢跨代理对的差异', async function() {
	const p = 'a'.repeat(2499), s = 'b'.repeat(499);
	const {section} = await compareSamples(p + '\u{20000}' + s, p + '\u{20001}' + s);
	assert.ok(textOf(section.querySelector('.cp-diff-del')).includes('\u{20000}'));
	assert.ok(textOf(section.querySelector('.cp-diff-add')).includes('\u{20001}'));
});

await test('FLOW-09 额外同前缀行不能抢占更匹配的长行', async function() {
	const p = 'a'.repeat(2100), s = 'b'.repeat(2100);
	for (const length of [502, 2050]) {
		const {section} = await compareSamples(p + 'X' + s, 'a'.repeat(length) + '!\n' + p + 'Y' + s);
		assert.match(textOf(section), /X/);
		assert.match(textOf(section), /Y/);
	}
});

await test('FLOW-09 短对比弹窗首尾 Tab 循环包含折叠标题', async function() {
	const { document, body } = await compareSamples('same', 'same');
	const first = body.querySelector('summary');
	const close = findButtonByText(document.body, '关闭');
	assert.equal(document.activeElement.localName, 'summary');
	dispatchDocument(document, 'keydown', { key: 'Tab', shiftKey: true });
	assert.equal(document.activeElement, close);
	dispatchDocument(document, 'keydown', { key: 'Tab' });
	assert.equal(document.activeElement, first);
});

for (const [ label, left, right, marker ] of [
	[ '二进制与同名文本', [ 0xff ], '/w==', 'base64' ],
	[ '无采样与占位文本', null, '（无采样）', '无采样' ],
	[ 'UTF-8 字节序标记', '\uFEFFabc', 'abc', 'BOM' ]
]) {
	await test(`FLOW-09 ${label}不会被误判为相同`, async function() {
		const { section, body } = await compareSamples(left, right);
		assert.doesNotMatch(textOf(body), /未发现差异/);
		assert.ok(section.hasAttribute('open'));
		assert.ok(textOf(section.querySelector('.cp-diff-del')).includes(marker));
		assert.ok(section.querySelector('.cp-diff-add'));
	});
}

await test('FLOW-09 JSON 只有空白变化时明确说明格式化相同但原文不同', async function() {
	const { body, section } = await compareSamples('{ "n":1}', '{"n": 1}');
	assert.match(textOf(body.querySelector('p')), /格式化后无差异/);
	assert.match(textOf(section.querySelector('.cp-diff-del')), /\{ "n":1\}/);
	assert.match(textOf(section.querySelector('.cp-diff-add')), /\{"n": 1\}/);
});

await test('FLOW-09 相同内容提示未发现差异，文本样本按普通文本安全展示', async function() {
	const shared = {
		...makeLightFlow('same-a'),
		request_headers: { 'X-Test': [ '<em>same</em>' ] },
		request_body_sample: Buffer.from('<em>same</em>').toString('base64'),
		response_body_sample: ''
	};
	const identical = comparePage([ shared, {
		...shared,
		id: 'same-b',
		started_at: '2026-01-03T03:04:05Z',
		completed_at: '2026-01-03T03:04:06Z'
	} ]);
	const modals = stubModal(identical.env, null);
	checkCompare(identical.root, 'same-a');
	checkCompare(identical.root, 'same-b');
	click(findButtonByText(identical.root, '对比所选（2/2）'));
	await settle(3);
	const text = textOf(modals[0].content);
	assert.ok(text.includes('未发现差异'));
	assert.ok(findElements(modals[0].content, el => el.localName === 'details').every(el => !el.hasAttribute('open')));
	assert.ok(text.includes('<em>same</em>'));
	const different = comparePage([
		{ ...shared, request_body_sample: Buffer.from('<em>old</em>').toString('base64') },
		{ ...shared, id: 'html-b', request_body_sample: Buffer.from('<em>new</em>').toString('base64') }
	]);
	const otherModals = stubModal(different.env, null);
	checkCompare(different.root, 'same-a');
	checkCompare(different.root, 'html-b');
	click(findButtonByText(different.root, '对比所选（2/2）'));
	await settle(3);
	const content = otherModals[0].content;
	assert.ok(textOf(content).includes('<em>old</em>'));
	assert.ok(textOf(content).includes('<em>new</em>'));
	assert.equal(findElements(content, el => el.localName === 'em').length, 0);
});

await test('FLOW-09 二进制样本标注显示方式，长文本仅展示差异附近', async function() {
	const binaryA = Buffer.from([ 0xff, 0xfe, 0x00 ]).toString('base64');
	const binaryB = Buffer.from([ 0xff, 0x00, 0xfe ]).toString('base64');
	const longA = Array.from({ length: 800 }, (_, i) => 'line ' + i).join('\n');
	const longB = longA.replace(/line 799$/, 'line 799 changed');
	const { env, root } = comparePage([
		{
			...makeLightFlow('bin-a'),
			request_body_sample: binaryA,
			response_body_sample: Buffer.from(longA).toString('base64')
		},
		{
			...makeLightFlow('bin-b'),
			request_body_sample: binaryB,
			response_body_sample: Buffer.from(longB).toString('base64')
		}
	]);
	const modals = stubModal(env, null);
	checkCompare(root, 'bin-a');
	checkCompare(root, 'bin-b');
	click(findButtonByText(root, '对比所选（2/2）'));
	await settle(3);
	const content = modals[0].content;
	const text = textOf(content);
	assert.ok(text.includes(binaryA));
	assert.ok(text.includes(binaryB));
	assert.ok(text.includes('base64'));
	const removed = findElements(content, el => el.classList.contains('cp-diff-del')).map(textOf);
	const added = findElements(content, el => el.classList.contains('cp-diff-add')).map(textOf);
	assert.ok(removed.some(line => line.includes('line 799')));
	assert.ok(added.some(line => line.includes('line 799 changed')));
	assert.ok(text.includes('仅展示差异附近'));
});

await test('FLOW-09 对比读取失败不弹窗且可重试，查询后迟到结果不打开', async function() {
	const a = { ...makeLightFlow('cmp-a'), request_headers: { 'X-Test': [ 'a' ] } };
	const b = { ...makeLightFlow('cmp-b') };
	let failedOnce = false;
	const { env, root } = comparePage([ a, b ], {
		get_flow: params => {
			if (params.id === 'cmp-b' && !failedOnce) {
				failedOnce = true;
				return { error: { code: 'not_found', message: 'flow 不存在' } };
			}
			return { result: { flow: params.id === 'cmp-a' ? a : b } };
		}
	});
	const notices = recordNotifications(env);
	const modals = stubModal(env, null);
	checkCompare(root, 'cmp-a');
	checkCompare(root, 'cmp-b');
	click(findButtonByText(root, '对比所选（2/2）'));
	await settle(3);
	assert.equal(modals.length, 0);
	assert.ok(notices.some(item => item.type === 'error' && item.message.includes('flow 不存在')));
	const retry = findButtonByText(root, '对比所选（2/2）');
	assert.equal(retry.disabled, false);
	click(retry);
	await settle(3);
	assert.equal(modals.length, 1);
	assert.equal(rpcCalls(env, 'get_flow').length, 4);

	let finishA, finishB;
	const gateA = new Promise(resolve => { finishA = resolve; });
	const gateB = new Promise(resolve => { finishB = resolve; });
	const delayed = comparePage([ a, b ], {
		get_flow: params => params.id === 'cmp-a' ? gateA : gateB
	});
	const delayedModals = stubModal(delayed.env, null);
	checkCompare(delayed.root, 'cmp-a');
	checkCompare(delayed.root, 'cmp-b');
	click(findButtonByText(delayed.root, '对比所选（2/2）'));
	await settle(3);
	click(findButtonByText(delayed.root, '重置筛选'));
	await settle(3);
	finishA({ result: { flow: a } });
	finishB({ result: { flow: b } });
	await settle(3);
	assert.equal(delayedModals.length, 0);
	assert.equal(findButtonByText(delayed.root, '对比所选（0/2）').disabled, true);
});

await test('FLOW-09 字节格式化值相同时仍按精确字节识别差异', async function() {
	const a = { ...makeLightFlow('bytes-a'), request_bytes: 1024, response_bytes: 3000 };
	const b = { ...makeLightFlow('bytes-b'), request_bytes: 1025, response_bytes: 3001 };
	const { env, root } = comparePage([ a, b ]);
	const modals = stubModal(env, null);
	checkCompare(root, 'bytes-a');
	checkCompare(root, 'bytes-b');
	click(findButtonByText(root, '对比所选（2/2）'));
	await settle(3);
	const text = textOf(modals[0].content);
	assert.ok(!text.includes('未发现差异'));
	assert.ok(text.includes('请求字节: 1.0 KiB（1024 B）'));
	assert.ok(text.includes('请求字节: 1.0 KiB（1025 B）'));
	assert.ok(text.includes('响应字节: 2.9 KiB（3000 B）'));
	assert.ok(text.includes('响应字节: 2.9 KiB（3001 B）'));
});

await test('FLOW-09 对比在途时清除、改选或自动刷新移出所选会丢弃旧结果', async function() {
	const flows = [ makeLightFlow('a'), makeLightFlow('b'), makeLightFlow('c') ];
	const finish = {};
	const gates = {};
	flows.slice(0, 2).forEach(flow => {
		gates[flow.id] = new Promise(resolve => { finish[flow.id] = resolve; });
	});
	const page = comparePage(flows, { get_flow: params => gates[params.id] });
	const modals = stubModal(page.env, null);
	checkCompare(page.root, 'a');
	checkCompare(page.root, 'b');
	click(findButtonByText(page.root, '对比所选（2/2）'));
	await settle();
	click(findButtonByText(page.root, '清除选择'));
	await settle();
	finish.a({ result: { flow: flows[0] } });
	finish.b({ result: { flow: flows[1] } });
	await settle(3);
	assert.equal(modals.length, 0);
	assert.equal(findButtonByText(page.root, '对比所选（0/2）').disabled, true);

	const flows2 = [ makeLightFlow('x'), makeLightFlow('y') ];
	const finish2 = {};
	const gates2 = {};
	flows2.forEach(flow => {
		gates2[flow.id] = new Promise(resolve => { finish2[flow.id] = resolve; });
	});
	const page2 = comparePage(flows2, { get_flow: params => gates2[params.id] });
	const modals2 = stubModal(page2.env, null);
	checkCompare(page2.root, 'x');
	checkCompare(page2.root, 'y');
	click(findButtonByText(page2.root, '对比所选（2/2）'));
	await settle();
	const box = compareBox(page2.root, 'x');
	box.checked = false;
	dispatch(box, 'change');
	await settle();
	finish2.x({ result: { flow: flows2[0] } });
	finish2.y({ result: { flow: flows2[1] } });
	await settle(3);
	assert.equal(modals2.length, 0);
	assert.equal(findButtonByText(page2.root, '对比所选（1/2）').disabled, true);

	const flows3 = [ makeLightFlow('r1'), makeLightFlow('r2'), makeLightFlow('r3') ];
	const finish3 = {};
	const gates3 = {};
	flows3.slice(0, 2).forEach(flow => {
		gates3[flow.id] = new Promise(resolve => { finish3[flow.id] = resolve; });
	});
	const page3 = comparePage(flows3, {
		get_flow: params => gates3[params.id],
		list_flows: () => ({ result: { flows: [ flows3[2] ] } })
	});
	const modals3 = stubModal(page3.env, null);
	checkCompare(page3.root, 'r1');
	checkCompare(page3.root, 'r2');
	click(findButtonByText(page3.root, '对比所选（2/2）'));
	await settle();
	click(findButtonByText(page3.root, '自动刷新'));
	page3.env.timers.runNext();
	await settle(3);
	assert.deepEqual(compareBoxes(page3.root).map(item => item.checked), [ false ]);
	assert.equal(findButtonByText(page3.root, '对比所选（0/2）').disabled, true);
	finish3.r1({ result: { flow: flows3[0] } });
	finish3.r2({ result: { flow: flows3[1] } });
	await settle(3);
	assert.equal(modals3.length, 0);
});

await test('FLOW-09 长差异限制展示行数与单行长度并明确提示', async function() {
	const oldLines = Array.from({ length: 700 }, (_, i) => 'old ' + i).join('\n');
	const newLines = Array.from({ length: 700 }, (_, i) => 'new ' + i).join('\n');
	const capped = comparePage([
		{ ...makeLightFlow('cap-a'), response_body_sample: Buffer.from(oldLines).toString('base64') },
		{ ...makeLightFlow('cap-b'), response_body_sample: Buffer.from(newLines).toString('base64') }
	]);
	const cappedModals = stubModal(capped.env, null);
	checkCompare(capped.root, 'cap-a');
	checkCompare(capped.root, 'cap-b');
	click(findButtonByText(capped.root, '对比所选（2/2）'));
	await settle(3);
	const cappedText = textOf(cappedModals[0].content);
	assert.match(cappedText, /\+700 \/ -700/);
	assert.ok(cappedText.includes('内容行数较多，未逐行对齐，按整段展示。'));
	assert.match(cappedText, /仅展示.*500 行/);
	const lines = findElements(cappedModals[0].content, el => el.classList.contains('cp-diff-line'));
	assert.ok(lines.length <= 500);
	assert.ok(lines.some(line => textOf(line).includes('old 0')));
	assert.ok(lines.some(line => textOf(line).includes('new 0')));

	const longLine = comparePage([
		{ ...makeLightFlow('line-a'), request_body_sample: Buffer.from('a'.repeat(2100)).toString('base64') },
		{ ...makeLightFlow('line-b'), request_body_sample: Buffer.from('b'.repeat(2100)).toString('base64') }
	]);
	const lineModals = stubModal(longLine.env, null);
	checkCompare(longLine.root, 'line-a');
	checkCompare(longLine.root, 'line-b');
	click(findButtonByText(longLine.root, '对比所选（2/2）'));
	await settle(3);
	assert.ok(textOf(lineModals[0].content).includes('…（本行已截断）'));
});

await test('FLOW-09 长单行只有尾部不同时仍展示改动位置', async function() {
	const prefix = 'k'.repeat(2200);
	const { section } = await compareSamples(prefix + 'before', prefix + 'after');
	assert.match(textOf(section.querySelector('.cp-diff-del')), /before/);
	assert.match(textOf(section.querySelector('.cp-diff-add')), /after/);
});

await test('FLOW-09 连续长行保留各自行尾变化，同字符追加不显示成相同片段', async function() {
	const a = 'a'.repeat(2200), b = 'b'.repeat(2200);
	const { section } = await compareSamples(`${a}old-1\n${b}old-2`, `${a}new-1\n${b}new-2`);
	for (const suffix of [ 'old-1', 'old-2', 'new-1', 'new-2' ])
		assert.ok(textOf(section).includes(suffix), `预览缺少 ${suffix}`);
	const append = (await compareSamples(a, a + 'a')).section;
	const preview = type => textOf(append.querySelector('.cp-diff-' + type)).slice(2);
	assert.notEqual(preview('del'), preview('add'));
	const prefix = 'a'.repeat(200) + '\u{20000}' + 'b'.repeat(1998);
	const unicode = (await compareSamples(prefix + 'X', prefix + 'Y')).section;
	assert.match(textOf(unicode.querySelector('.cp-diff-del')), /X/);
	assert.match(textOf(unicode.querySelector('.cp-diff-add')), /Y/);
	assert.doesNotMatch(textOf(unicode), /[\uD800-\uDFFF]/u);
});

await test('FLOW-09 自动刷新保留当前页已选请求并恢复表格位置', async function() {
	const flows = [ makeLightFlow('keep-a'), makeLightFlow('keep-b'), makeLightFlow('keep-c') ];
	const reordered = [ flows[1], flows[0], flows[2] ];
	const { env, root } = comparePage(flows, {
		list_flows: () => ({ result: { flows: reordered } })
	});
	checkCompare(root, 'keep-a');
	checkCompare(root, 'keep-b');
	const table = root.querySelector('.cp-table-scroll.cp-flow-table');
	assert.ok(table);
	table.scrollLeft = 180;
	table.scrollTop = 260;
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle(3);
	assert.deepEqual(compareBoxes(root).map(box => box.value), reordered.map(flow => flow.id));
	assert.equal(compareBox(root, 'keep-a').checked, true);
	assert.equal(compareBox(root, 'keep-b').checked, true);
	assert.equal(compareBox(root, 'keep-c').checked, false);
	assert.equal(findButtonByText(root, '对比所选（2/2）').disabled, false);
	assert.equal(root.querySelector('.cp-table-scroll.cp-flow-table').scrollLeft, 180);
	assert.equal(root.querySelector('.cp-table-scroll.cp-flow-table').scrollTop, 260);
	click(findButtonByText(root, '暂停刷新'));
});

// WEB-06、WEB-13：详情请求与页面、会话变更交错。
for (const scenario of [ '切换页面', '退出登录', '协议内容返回 401' ]) {
	await test(scenario + '后不再弹出上一页的 Flow 详情', async function() {
		const flow = makeLightFlow('flow-late');
		let finish;
		const delayed = new Promise(resolve => { finish = resolve; });
		const rpc = rpcRespond({
			status: () => ({ result: {} }),
			get_config: () => ({ result: { config: {} } }),
			list_flows: () => ({ result: { flows: [ flow ] } }),
			get_flow: () => ({ result: { flow } }),
			get_flow_content: () => delayed
		});
		const env = createViewEnv({
			view: 'flows', hash: '#/flows',
			respond: record => {
				if (record.url === '/api/session')
					return jsonResponse(200, { authenticated: true, username: 'test', csrf_token: 'test' });
				if (record.url === '/api/logout')
					return jsonResponse(200, {});
				return rpc(record);
			}
		});
		loadView(env, 'overview');
		const body = env.document.body;
		body.appendChild(env.CP.dom.el('main', { id: 'app' }));
		loadApp(env);
		await settle();
		click(findDetailButtons(body)[0]);
		await settle();
		assert.equal(rpcCalls(env, 'get_flow_content').length, 1);
		env.CP.runtime.notify('info', '旧页通知');
		if (scenario === '切换页面') {
			env.window.location.hash = '#/overview';
			dispatch(env.window, 'hashchange');
		} else if (scenario === '退出登录') {
			click(findButtonByText(body, '退出'));
			assert.equal(env.fetchCalls.at(-1).init.headers['X-CSRF-Token'], 'test');
		}
		await settle();
		finish(scenario === '协议内容返回 401' ? jsonResponse(401, { error: { code: 'unauthorized' } }) : { result: {} });
		await settle();
		assert.equal(env.document.title, (scenario === '切换页面' ? '概览' : '登录') + ' · 抓包代理');
		assert.doesNotMatch(textOf(body), /Flow 详情|flow-late|旧页通知/);
		assert.equal(body.querySelector('[role="dialog"]'), null);
	});
}

await test('Flow 详情请求在途去重并在 get_flow 成功后展示正文', async function() {
	const light = makeLightFlow('flow-light-1');
	const full = Object.assign({}, light, {
		route_id: 'route-1',
		request_headers: { 'X-Test': [ 'abc' ] },
		response_headers: { 'Content-Type': [ 'text/plain' ] },
		request_body_sample: Buffer.from('hello detail').toString('base64'),
		response_body_sample: Buffer.from('response body').toString('base64')
	});
	let resolveDetail;
	const detailGate = new Promise(function(resolve) { resolveDetail = resolve; });
	let detailCalls = 0;
	let contentCalls = 0;
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow_content: function() {
				contentCalls++;
				return { result: { protocol_content: [], protocol_content_truncated: false } };
			},
			get_flow: function() {
				detailCalls++;
				return detailGate;
			}
		})
	});
	const view = makeView(env, 'flows');
	const modals = stubModal(env, null);
	view.store = { status: {}, config: { devices: [], upstreams: [] }, revision: 1 };
	view.state = { filters: filterState(), offset: 0, flows: [ light ], lastCount: 1 };
	view.root = env.CP.dom.el('div');
	view.draw();
	const first = view.loadDetail('flow-light-1');
	const second = view.loadDetail('flow-light-1');
	await settle(2);
	assert.equal(detailCalls, 1, '在途详情请求应去重');
	assert.equal(contentCalls, 1, '协议内容也应只请求一次');
	await second;
	assert.equal(modals.length, 0, '详情不使用模态弹窗');
	assert.equal(view.detailHost.hidden, false, '详情读取中应展示检查器');
	assert.match(textOf(view.detailHost), /正在读取详情/);
	resolveDetail({ result: { flow: full } });
	await first;
	assert.equal(detailCalls, 1);
	assert.equal(modals.length, 0);
	assert.equal(view.detailHost.hidden, false);
	assert.equal(view.detailPanels.overview.hidden, false, '默认展示概览');
	assert.equal(view.detailPanels.request.hidden, true);
	assert.ok(textOf(view.detailPanels.overview).indexOf('flow-light-1') >= 0);
	view.setDetailTab('request', false);
	assert.equal(view.detailPanels.request.hidden, false);
	assert.ok(textOf(view.detailPanels.request).indexOf('X-Test: abc') >= 0);
	assert.ok(textOf(view.detailPanels.request).indexOf('hello detail') >= 0);
	view.setDetailTab('response', false);
	assert.ok(textOf(view.detailPanels.response).indexOf('response body') >= 0);
});

await test('Flow 详情 get_flow 失败在检查器内提示错误且可重试', async function() {
	const light = makeLightFlow('flow-light-1');
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow_content: function() {
				return { result: { protocol_content: [], protocol_content_truncated: false } };
			},
			get_flow: function() {
				return { error: { code: 'not_found', message: 'flow 不存在' } };
			}
		})
	});
	const view = makeView(env, 'flows');
	const notifications = recordNotifications(env);
	const modals = stubModal(env, null);
	view.store = { status: {}, config: { devices: [], upstreams: [] }, revision: 1 };
	view.state = { filters: filterState(), offset: 0, flows: [ light ], lastCount: 1 };
	view.root = env.CP.dom.el('div');
	view.draw();
	const button = findDetailButtons(view.root)[0];
	assert.ok(button);
	click(button);
	await settle(3);
	assert.equal(rpcCalls(env, 'get_flow').length, 1);
	assert.equal(modals.length, 0);
	assert.equal(view.detailHost.hidden, false);
	assert.match(textOf(view.detailHost), /读取详情失败：flow 不存在/);
	assert.ok(notifications.some(function(n) {
		return n.type === 'error' && n.message.indexOf('flow 不存在') >= 0;
	}));
	assert.equal(button.disabled, false, '失败后按钮应恢复可用');
	assert.ok(view.detailRetryButton, '检查器应提供重试入口');
	assert.equal(view.detailRetryButton.disabled, false);
	click(view.detailRetryButton);
	await settle(3);
	assert.equal(rpcCalls(env, 'get_flow').length, 2, '失败后应可重新请求');
	assert.equal(view.detailHost.hidden, false);
});

await test('Flow 详情通过 get_flow_content 展示协议内容、方向与截断', async function() {
	const light = makeLightFlow('flow-content-1');
	const detailFlow = Object.assign({}, light, {
		request_headers: {},
		response_headers: { 'Content-Type': [ 'text/event-stream' ] },
		request_body_sample: '',
		response_body_sample: ''
	});
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow: function() { return { result: { flow: detailFlow } }; },
			get_flow_content: function() {
				return { result: {
					protocol_content: [
						{
							plugin: 'protocol_sse', direction: 'server_to_client', kind: 'event', text: true,
							attributes: { event: 'message', id: '7' },
							data: Buffer.from('hello').toString('base64'), data_bytes: 5, truncated: false
						},
						{
							plugin: 'protocol_ws', direction: 'client_to_server', kind: 'binary', text: false,
							data: Buffer.from('binary').toString('base64'), data_bytes: 6, truncated: false
						},
						{
							plugin: 'protocol_ws', direction: 'client_to_server', kind: 'text', text: true,
							data: '', data_bytes: 10, truncated: true
						}
					],
					protocol_content_truncated: true
				} };
			}
		})
	});
	const view = makeView(env, 'flows');
	const modals = stubModal(env, null);
	view.store = {
		status: {
			protocol_plugins: [
				{ id: 'protocol_sse', name: 'SSE 事件解析' },
				{ id: 'protocol_ws', name: 'WebSocket 内容解析' }
			]
		},
		config: { devices: [], upstreams: [] },
		revision: 1
	};
	view.state = { filters: filterState(), offset: 0, flows: [ light ], lastCount: 1 };
	view.root = env.CP.dom.el('div');
	view.draw();
	click(findDetailButtons(view.root)[0]);
	await settle(3);
	assert.equal(modals.length, 0);
	assert.equal(view.detailHost.hidden, false);
	const protocolTab = view.detailTabButtons.protocol;
	assert.ok(protocolTab, '应提供协议内容标签页');
	assert.match(textOf(protocolTab), /协议内容（3）/);
	click(protocolTab);
	const text = textOf(view.detailPanels.protocol);
	assert.ok(text.indexOf('SSE 事件解析') >= 0);
	assert.ok(text.indexOf('源站→客户端') >= 0);
	assert.ok(text.indexOf('客户端→源站') >= 0);
	assert.ok(text.indexOf('event=message') >= 0);
	assert.ok(text.indexOf('hello') >= 0);
	assert.ok(text.indexOf('非文本内容，显示 base64') >= 0);
	assert.ok(text.indexOf(Buffer.from('binary').toString('base64')) >= 0);
	assert.ok(text.indexOf('协议内容不完整：可能因采样预算、记录上限或插件异常被省略') >= 0);
	assert.ok(text.indexOf('原始数据 10 B（已截断）') >= 0);
	const contentRecord = rpcCalls(env, 'get_flow_content')[0];
	assert.equal(contentRecord.body.params.id, 'flow-content-1');
});

await test('协议内容读取失败仍展示 Flow 详情并提示原因', async function() {
	const light = makeLightFlow('flow-content-1');
	const detailFlow = Object.assign({}, light, {
		request_headers: {},
		response_headers: {},
		request_body_sample: '',
		response_body_sample: ''
	});
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow: function() { return { result: { flow: detailFlow } }; },
			get_flow_content: function() {
				return { error: { code: 'internal_error', message: '协议内容暂不可用' } };
			}
		})
	});
	const view = makeView(env, 'flows');
	const modals = stubModal(env, null);
	view.store = { status: {}, config: { devices: [], upstreams: [] }, revision: 1 };
	view.state = { filters: filterState(), offset: 0, flows: [ light ], lastCount: 1 };
	view.root = env.CP.dom.el('div');
	view.draw();
	click(findDetailButtons(view.root)[0]);
	await settle(3);
	assert.equal(modals.length, 0);
	assert.equal(view.detailHost.hidden, false);
	click(view.detailTabButtons.protocol);
	const text = textOf(view.detailPanels.protocol);
	assert.ok(text.indexOf('读取协议内容失败：协议内容暂不可用') >= 0);
	assert.ok(textOf(view.detailPanels.overview).indexOf('example.com') >= 0);
});

await test('协议内容为空但已截断仍提示内容不完整', async function() {
	const light = makeLightFlow('flow-content-1');
	const detailFlow = Object.assign({}, light, {
		request_headers: {},
		response_headers: {},
		request_body_sample: '',
		response_body_sample: ''
	});
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow: function() { return { result: { flow: detailFlow } }; },
			get_flow_content: function() {
				return { result: { protocol_content: [], protocol_content_truncated: true } };
			}
		})
	});
	const view = makeView(env, 'flows');
	const modals = stubModal(env, null);
	view.store = { status: {}, config: { devices: [], upstreams: [] }, revision: 1 };
	view.state = { filters: filterState(), offset: 0, flows: [ light ], lastCount: 1 };
	view.root = env.CP.dom.el('div');
	view.draw();
	click(findDetailButtons(view.root)[0]);
	await settle(3);
	assert.equal(modals.length, 0);
	assert.equal(view.detailHost.hidden, false);
	click(view.detailTabButtons.protocol);
	const text = textOf(view.detailPanels.protocol);
	assert.ok(text.indexOf('协议内容不完整：可能因采样预算、记录上限或插件异常被省略') >= 0);
});

await test('Flows 工作区用高密度记录表与内联检查器组织，并显示捕获状态', function() {
	const { view, root } = flowPage([ makeLightFlow('layout') ]);
	assert.ok(root.classList.contains('cp-flows-page'));
	assert.ok(root.querySelector('.cp-flow-workspace'));
	assert.ok(root.querySelector('.cp-flow-list-pane'));
	assert.equal(root.querySelector('.cp-flow-inspector').hidden, true);
	assert.equal(root.querySelector('.cp-flow-primary'), null);
	assert.deepEqual(
		Array.from(root.querySelector('.cp-flow-table-grid').querySelector('thead').querySelectorAll('th')).map(th => textOf(th).trim()),
		[ '对比', '请求', '状态', '时间', '耗时', '大小', '上游', '操作' ]
	);
	assert.equal(root.querySelector('.cp-flow-table').getAttribute('role'), 'region');
	view.store.status = { capture_enabled: false };
	view.updateCaptureStatus();
	assert.match(textOf(root.querySelector('.cp-flows-head')), /数据面捕获已关闭/);
	view.store.status = { capture_enabled: true };
	view.updateCaptureStatus();
	assert.match(textOf(root.querySelector('.cp-flows-head')), /数据面捕获已开启/);
});

await test('Flows 矮视口回退到页面滚动，避免记录表被挤压', function() {
	const css = read('internal/web/assets/app.css');
	const start = css.indexOf('@media (max-height: 600px)');
	assert.ok(start >= 0, '应提供矮视口的页面滚动回退');
	const block = css.slice(start, css.indexOf('@media (pointer: coarse)', start));
	assert.match(block, /body\[data-route="flows"\] \.cp-shell\s*\{[^}]*height: auto;[^}]*overflow: visible;/);
	assert.match(block, /\.cp-flow-table\.cp-table-scroll\s*\{[^}]*max-height: 62vh;/);
});

await test('Flows 行点击打开内联详情，勾选与按钮不误触发', async function() {
	const flow = {
		...makeLightFlow('row-open'),
		request_headers: { 'X-Row': [ 'alpha' ] }
	};
	const { env, root, view } = comparePage([ flow ], {
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	const row = root.querySelector('.cp-flow-row');
	const checkbox = row.querySelector('.cp-compare-select');
	const detailButton = row.querySelector('.cp-flow-detail');
	dispatch(row, 'click', { target: checkbox });
	dispatch(row, 'click', { target: detailButton });
	await settle(2);
	assert.equal(view.detail, null, '勾选或点击详情按钮不应同时触发行点击');
	assert.equal(rpcCalls(env, 'get_flow').length, 0);
	dispatch(row, 'click', { target: row.querySelector('.cp-flow-path') });
	await settle(3);
	assert.equal(view.detail?.id, 'row-open');
	assert.equal(view.detailHost.hidden, false);
	assert.ok(row.classList.contains('cp-flow-row-active'));
	assert.equal(rpcCalls(env, 'get_flow').length, 1);
	dispatch(row, 'click', { target: row.querySelector('.cp-flow-path') });
	click(detailButton);
	await settle(2);
	assert.equal(rpcCalls(env, 'get_flow').length, 1, '已加载的同一条详情不应重复请求');
});

await test('Flows 详情标签页默认概览，可用键盘切换并保持单一面板', async function() {
	const flow = {
		...makeLightFlow('tab-flow'),
		request_headers: { 'X-Test': [ 'abc' ] },
		response_headers: { 'Content-Type': [ 'text/plain' ] },
		request_body_sample: Buffer.from('request body').toString('base64'),
		response_body_sample: Buffer.from('response body').toString('base64')
	};
	const { env, root, view } = comparePage([ flow ], {
		get_flow_content: () => ({
			result: {
				protocol_content: [ {
					plugin: 'protocol_ws', direction: 'client_to_server', kind: 'text', text: true,
					data: Buffer.from('hello').toString('base64'), data_bytes: 5
				} ],
				protocol_content_truncated: false
			}
		})
	});
	click(findDetailButtons(root)[0]);
	await settle(3);
	const tabs = view.detailTabButtons;
	assert.deepEqual(Object.keys(tabs), [ 'overview', 'request', 'response', 'protocol' ]);
	assert.equal(view.detailHost.querySelectorAll('[role="tab"]').length, 4);
	assert.equal(view.detailHost.querySelectorAll('[role="tabpanel"]').length, 4);
	assert.equal(view.detail.tab, 'overview');
	assert.equal(tabs.overview.getAttribute('aria-selected'), 'true');
	assert.equal(view.detailPanels.overview.hidden, false);
	assert.equal(view.detailPanels.request.hidden, true);
	assert.equal(tabs.overview.getAttribute('aria-controls'), view.detailPanels.overview.id);
	assert.match(textOf(tabs.protocol), /协议内容（1）/);
	click(tabs.request);
	assert.equal(tabs.request.getAttribute('aria-selected'), 'true');
	assert.equal(view.detailPanels.request.hidden, false);
	assert.equal(view.detailPanels.overview.hidden, true);
	tabs.request.focus();
	const tablist = view.detailHost.querySelector('[role="tablist"]');
	dispatch(tablist, 'keydown', { key: 'ArrowRight' });
	assert.equal(view.detail.tab, 'response');
	assert.equal(env.document.activeElement, tabs.response);
	assert.equal(tabs.request.getAttribute('tabindex'), '-1');
	assert.equal(tabs.response.getAttribute('tabindex'), '0');
	dispatch(tablist, 'keydown', { key: 'End' });
	assert.equal(view.detail.tab, 'protocol');
	assert.equal(view.detailPanels.protocol.hidden, false);
	dispatch(tablist, 'keydown', { key: 'Home' });
	assert.equal(view.detail.tab, 'overview');
	dispatch(tablist, 'keydown', { key: 'ArrowLeft' });
	assert.equal(view.detail.tab, 'protocol', '左右方向键应在标签间循环');
});

await test('Flows 详情复制按钮复制请求头与正文样本并反馈', async function() {
	const flow = {
		...makeLightFlow('copy-flow'),
		request_headers: { 'X-Test': [ 'alpha' ], 'Content-Type': [ 'text/plain' ] },
		response_headers: { 'X-Resp': [ 'beta' ] },
		request_body_sample: Buffer.from('copy me').toString('base64')
	};
	const { env, root, view } = comparePage([ flow ], {
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	const writes = [];
	env.window.navigator = {
		clipboard: {
			writeText: function(text) {
				writes.push(text);
				return Promise.resolve();
			}
		}
	};
	const notifications = recordNotifications(env);
	click(findDetailButtons(root)[0]);
	await settle(3);
	click(view.detailTabButtons.request);
	const headerCopy = view.detailHost.querySelector('[aria-label="复制请求头"]');
	const bodyCopy = view.detailHost.querySelector('[aria-label="复制请求正文样本原文"]');
	assert.ok(headerCopy);
	assert.ok(bodyCopy);
	click(headerCopy);
	await settle();
	click(bodyCopy);
	await settle();
	assert.match(writes[0], /X-Test: alpha/);
	assert.match(writes[0], /Content-Type: text\/plain/);
	assert.equal(writes[1], 'copy me');
	assert.ok(notifications.some(n => n.type === 'success' && n.message.includes('已复制请求头')));
	assert.ok(notifications.some(n => n.type === 'success' && n.message.includes('已复制请求正文样本')));
	click(view.detailTabButtons.response);
	assert.ok(view.detailHost.querySelector('[aria-label="复制响应头"]'));
	assert.equal(view.detailHost.querySelector('[aria-label="复制响应正文样本原文"]'), null,
		'无采样时不提供正文复制按钮');
});

await test('Flows 窄屏详情占满页面，关闭后回焦并恢复滚动位置', async function() {
	const { env, root, view } = comparePage([ makeLightFlow('narrow') ], {
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	env.window.matchMedia = () => ({ matches: true });
	env.window.scrollY = 480;
	const scrolls = [];
	env.window.scrollTo = (x, y) => { scrolls.push([ x, y ]); };
	const trigger = findDetailButtons(root)[0];
	click(trigger);
	await settle(3);
	assert.equal(view.detailHost.hidden, false);
	assert.ok(view.detailHost.contains(env.document.activeElement), '窄屏应将焦点移入详情');
	assert.equal(env.document.activeElement, view.closeButton);
	assert.deepEqual(scrolls.at(-1), [ 0, 0 ]);
	click(view.closeButton);
	await settle();
	assert.equal(view.detailHost.hidden, true);
	assert.equal(env.document.activeElement, trigger, '关闭后焦点回到原详情按钮');
	assert.deepEqual(scrolls.at(-1), [ 0, 480 ]);
});

await test('Flows 详情 Esc 在空白焦点下关闭且不抢占筛选输入', async function() {
	const { env, root, view } = comparePage([ makeLightFlow('escape-flow') ], {
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	click(findDetailButtons(root)[0]);
	await settle(3);
	const keyword = root.querySelector('[name="keyword"]');
	keyword.focus();
	dispatchDocument(env.document, 'keydown', { key: 'Escape' });
	assert.equal(view.detail?.id, 'escape-flow', '筛选输入框中的 Esc 不应关闭详情');
	assert.equal(view.detailHost.hidden, false);
	env.document.body.focus();
	dispatchDocument(env.document, 'keydown', { key: 'Escape' });
	assert.equal(view.detailHost.hidden, true, '焦点不在筛选区时 Esc 应关闭详情');
	assert.equal(env.document.activeElement, findDetailButtons(root)[0]);
});

await test('Flows 查询结果移除当前详情时关闭检查器并清除行标记', async function() {
	const first = makeLightFlow('row-a');
	const second = makeLightFlow('row-b');
	const { env, root, view } = comparePage([ first, second ], {
		list_flows: () => ({ result: { flows: [ second ] } }),
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.equal(view.detail?.id, 'row-a');
	assert.ok(root.querySelector('.cp-flow-row-active'));
	click(findButtonByText(root, '查询'));
	await settle(3);
	assert.equal(view.detail, null);
	assert.equal(view.detailHost.hidden, true);
	assert.equal(root.querySelector('.cp-flow-row-active'), null);
	assert.equal(root.querySelector('.cp-flow-row[data-flow-id="row-a"]'), null);
});

await test('FLOW-06 自动刷新发现新记录时高亮且保留筛选草稿', async function() {
	const old = makeLightFlow('old');
	const fresh = makeLightFlow('fresh');
	const { env, root } = flowPage([ old ], () => ({ result: { flows: [ fresh, old ] } }));
	env.document.body.appendChild(root);
	const draft = root.querySelector('[name="keyword"]');
	draft.value = '尚未提交';
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle(3);
	const freshRow = root.querySelector('[data-flow-id="fresh"]');
	assert.ok(freshRow, '自动刷新应显示新记录');
	assert.ok(freshRow.classList.contains('cp-flow-row-new'), '新记录应高亮');
	assert.equal(root.querySelector('[data-flow-id="old"]').classList.contains('cp-flow-row-new'), false);
	assert.equal(root.querySelector('[name="keyword"]'), draft);
	assert.equal(draft.value, '尚未提交');
	click(findButtonByText(root, '暂停刷新'));
	env.timers.runAll();
	await settle();
});

await test('FLOW-06 检查详情时可继续轮询且保留当前详情', async function() {
	const inspected = makeLightFlow('inspected');
	const incoming = makeLightFlow('incoming');
	const { env, root, view } = comparePage([ inspected ], {
		list_flows: () => ({ result: { flows: [ incoming, inspected ] } }),
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.equal(view.detail?.id, 'inspected');
	view.detailTabButtons.response.focus();
	assert.equal(view.records.contains(env.document.activeElement), false, '焦点应已离开记录区');
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle(3);
	const incomingRow = root.querySelector('[data-flow-id="incoming"]');
	assert.ok(incomingRow, '详情打开时仍应更新记录');
	assert.ok(incomingRow.classList.contains('cp-flow-row-new'));
	assert.equal(view.detail?.id, 'inspected', '轮询不应关闭当前详情');
	assert.equal(view.detailHost.hidden, false);
	assert.ok(root.querySelector('[data-flow-id="inspected"]').classList.contains('cp-flow-row-active'));
	assert.equal(root.querySelector('[data-flow-id="inspected"]').getAttribute('aria-current'), 'true');
	click(findButtonByText(root, '暂停刷新'));
	env.timers.runAll();
	await settle();
});

await test('FLOW-06 直接点击详情后自动刷新继续并恢复触发按钮焦点', async function() {
	const inspected = makeLightFlow('inspected');
	const incoming = makeLightFlow('incoming');
	const { env, root, view } = comparePage([ inspected ], {
		list_flows: () => ({ result: { flows: [ incoming, inspected ] } }),
		get_flow_content: () => ({ result: { protocol_content: [] } })
	});
	const trigger = findDetailButtons(root)[0];
	trigger.focus();
	click(trigger);
	await settle(3);
	assert.equal(view.detail?.id, 'inspected');
	assert.equal(env.document.activeElement, trigger, '桌面打开详情后焦点可留在触发按钮');
	click(findButtonByText(root, '自动刷新'));
	env.timers.runNext();
	await settle(3);
	const row = root.querySelector('[data-flow-id="inspected"]');
	assert.ok(root.querySelector('[data-flow-id="incoming"]').classList.contains('cp-flow-row-new'));
	assert.equal(view.detail?.id, 'inspected');
	assert.equal(row.getAttribute('aria-current'), 'true');
	const nextTrigger = row.querySelector('.cp-flow-detail');
	assert.equal(env.document.activeElement, nextTrigger, '重绘后焦点应回到当前详情的触发按钮');
	click(findButtonByText(root, '暂停刷新'));
	env.timers.runAll();
	await settle();
});

// ========== 请求修改管理页 ==========

function makeRewriteConfig() {
	return {
		revision: 1,
		devices: [],
		upstreams: [],
		request_modification: {
			enabled: true,
			rules: [
				{
					id: 'rule-a', name: '改写订单', enabled: true,
					match: { host: 'example.com', methods: [ 'POST' ], path: { mode: 'prefix', value: '/api/' } },
					action: { method: 'PUT', path: '/api/changed', query: [ { op: 'set', name: 'q', value: '1' } ] }
				},
				{
					id: 'rule-b', name: '停用规则', enabled: false,
					match: {},
					action: { headers: [ { op: 'remove', name: 'X-Remove' } ] }
				}
			]
		}
	};
}

function createRewriteEnv(config, handlers) {
	let current = config;
	const env = createViewEnv({
		view: 'rewrites',
		respond: rpcRespond(Object.assign({
			get_config: function() { return { result: { revision: current.revision, config: current } }; },
			apply_config: function(params) {
				current = Object.assign({}, params.config, { revision: params.expected_revision + 1 });
				return { result: { revision: current.revision, config: current } };
			}
		}, handlers || {}))
	});
	return { env: env, current: function() { return current; } };
}

async function rewritePage(config, handlers) {
	const created = createRewriteEnv(config, handlers);
	const view = makeView(created.env, 'rewrites');
	const data = await view.load();
	view.render(data);
	created.env.document.body.appendChild(view.root);
	return { env: created.env, view: view, root: view.root, current: created.current };
}

function clickButtonText(root, text, index) {
	const button = findElements(root, el => el.localName === 'button' && textOf(el).trim() === text)[index || 0];
	assert.ok(button, '缺少按钮：' + text);
	click(button);
	return button;
}

await test('请求修改页展示规则、支持新增编辑并保存应用', async function() {
	const page = await rewritePage(makeRewriteConfig());
	const { env, view, root } = page;
	assert.ok(root.classList.contains('cp-rewrites-page'));
	const initial = textOf(root);
	assert.match(initial, /改写订单/);
	assert.match(initial, /停用规则/);
	assert.match(initial, /全部请求/);
	assert.match(initial, /规则按列表从上到下依次执行/);
	assert.match(initial, /测试预览/);

	clickButtonText(root, '添加规则');
	await settle();
	assert.ok(view.editor, '点击添加应打开规则编辑器');
	view.editorFields.idInput.value = 'rule-ui';
	view.editorFields.nameInput.value = '界面新增规则';
	view.editorFields.hostInput.value = 'api.example.com';
	view.editorFields.methodsInput.value = 'post, put';
	view.editorFields.actionMethod.value = 'patch';
	view.editorFields.actionPath.value = '/v2/items';
	clickButtonText(root, '添加查询条件');
	await settle();
	view.editorFields.matchQueryRows[0].name.value = 'debug';
	view.editorFields.matchQueryRows[0].mode.value = 'exists';
	clickButtonText(root, '添加查询动作');
	await settle();
	view.editorFields.queryRows[0].op.value = 'remove';
	view.editorFields.queryRows[0].name.value = 'debug';
	clickButtonText(root, '添加请求头动作');
	await settle();
	view.editorFields.headerRows[0].op.value = 'set';
	view.editorFields.headerRows[0].name.value = 'X-UI';
	view.editorFields.headerRows[0].value.value = 'yes';
	view.editorFields.bodyMode.value = 'json_merge';
	dispatch(view.editorFields.bodyMode, 'change');
	await settle();
	view.editorFields.bodyValue.value = '{"enabled":true,"remove":null}';
	clickButtonText(root, '应用到草稿');
	await settle(3);
	assert.equal(view.editor, null);
	assert.equal(view.draft.request_modification.rules.length, 3);
	const added = view.draft.request_modification.rules[2];
	assert.equal(added.id, 'rule-ui');
	assert.deepEqual(added.match.methods, [ 'POST', 'PUT' ]);
	assert.equal(added.match.query[0].mode, 'exists');
	assert.equal(added.action.query[0].op, 'remove');
	assert.equal(added.action.headers[0].name, 'X-UI');
	assert.equal(added.action.body.mode, 'json_merge');
	assert.match(textOf(root), /有未保存的修改/);
	assert.equal(view.hasUnsavedChanges(), true);

	clickButtonText(root, '保存并应用');
	await settle(4);
	const applied = rpcCalls(env, 'apply_config');
	assert.equal(applied.length, 1);
	assert.equal(applied[0].body.params.expected_revision, 1);
	assert.equal(applied[0].body.params.config.request_modification.rules.length, 3);
	assert.equal(page.current().revision, 2);
	assert.match(textOf(root), /配置已同步/);
	assert.equal(view.hasUnsavedChanges(), false);

	view.draft.request_modification.enabled = false;
	let prevented = false;
	env.window.dispatch('beforeunload', {
		preventDefault: function() { prevented = true; },
		returnValue: undefined
	});
	assert.equal(prevented, true, '有未保存修改时离开页面应触发浏览器提示');
});

await test('请求修改页支持排序、复制、启停、删除与未保存刷新确认', async function() {
	const page = await rewritePage(makeRewriteConfig());
	const { env, view, root } = page;
	const modals = stubModal(env, true);

	clickButtonText(root, '下移', 0);
	await settle();
	assert.deepEqual(view.draft.request_modification.rules.map(rule => rule.id), [ 'rule-b', 'rule-a' ]);
	clickButtonText(root, '启用', 0);
	await settle();
	assert.equal(view.draft.request_modification.rules[0].enabled, true, '停用规则应可一键启用');

	clickButtonText(root, '复制', 1);
	await settle();
	assert.deepEqual(view.draft.request_modification.rules.map(rule => rule.id), [ 'rule-b', 'rule-a', 'rule-a-copy' ]);
	assert.equal(view.draft.request_modification.rules[2].enabled, false, '复制的规则默认停用');
	assert.match(textOf(root), /rule-a-copy/);

	clickButtonText(root, '删除', 2);
	await settle(3);
	assert.ok(modals.length >= 1, '删除前应确认');
	assert.deepEqual(view.draft.request_modification.rules.map(rule => rule.id), [ 'rule-b', 'rule-a' ]);

	clickButtonText(root, '刷新');
	await settle(3);
	assert.equal(modals.length, 2, '有未保存修改时刷新应先确认');
	assert.match(textOf(root), /配置已同步/);
	assert.equal(rpcCalls(env, 'get_config').length, 2);
});

await test('请求修改预览只读、展示差异并拦截本地非法输入', async function() {
	let previewParams = null;
	const result = {
		modified: true,
		body_modified: true,
		effective_host: 'other.example.com',
		rules: [ { id: 'rule-a', name: '改写订单', outcome: 'applied', message: '' } ],
		original: {
			method: 'POST', url: 'https://example.com/api?drop=1', host: 'example.com',
			headers: { 'X-Old': [ 'a', 'b' ] }, body: '{"name":"client"}', body_bytes: 16,
			body_truncated: false
		},
		forwarded: {
			method: 'PUT', url: 'https://other.example.com/api?q=1', host: 'other.example.com',
			headers: { 'X-Old': [ 'a', 'b' ], 'X-New': [ '1' ] }, body: '{"name":"server"}', body_bytes: 16,
			body_truncated: false
		}
	};
	const page = await rewritePage(makeRewriteConfig(), {
		preview_request_rules: function(params) {
			previewParams = params;
			return { result: result };
		}
	});
	const { env, view, root } = page;
	view.previewInputs = {
		method: 'POST',
		url: 'https://example.com/api?drop=1',
		headers: 'X-Old: a\nX-Old: b',
		body: '{"name":"client"}',
		device_mac: '02:11:22:33:44:55'
	};
	view.draw();
	clickButtonText(root, '测试规则');
	await settle(3);
	assert.ok(previewParams, '应调用只读预览 RPC');
	assert.equal(previewParams.method, 'POST');
	assert.equal(previewParams.url, 'https://example.com/api?drop=1');
	assert.deepEqual(previewParams.headers, { 'X-Old': [ 'a', 'b' ] });
	assert.equal(previewParams.body, '{"name":"client"}');
	assert.equal(previewParams.device_mac, '02:11:22:33:44:55');
	assert.equal(previewParams.request_modification.enabled, true);
	assert.equal(previewParams.request_modification.rules.length, 2);
	const rendered = textOf(root);
	assert.match(rendered, /存在净修改/);
	assert.match(rendered, /正文已修改/);
	assert.match(rendered, /原始请求/);
	assert.match(rendered, /转发请求/);
	assert.match(rendered, /other\.example\.com/);
	assert.match(rendered, /已应用/);
	assert.ok(root.querySelector('.cp-rewrite-changed'), '差异字段应标记');
	const previewCalls = rpcCalls(env, 'preview_request_rules').length;

	view.previewInputs.url = 'ftp://example.com/a';
	view.draw();
	clickButtonText(root, '测试规则');
	await settle(3);
	assert.equal(rpcCalls(env, 'preview_request_rules').length, previewCalls, '本地非法 URL 不应请求服务端');
	assert.match(textOf(root), /URL 必须是带主机的 http 或 https 地址/);

	view.previewInputs.url = 'https://example.com/';
	view.previewInputs.headers = 'Bad Header: value';
	view.draw();
	clickButtonText(root, '测试规则');
	await settle(3);
	assert.equal(rpcCalls(env, 'preview_request_rules').length, previewCalls, '非法请求头名称不应请求服务端');
	assert.match(textOf(root), /请求头名称非法/);
});

await test('请求修改页面支持编辑器取消且不改变草稿', async function() {
	const page = await rewritePage(makeRewriteConfig());
	const { root, view } = page;
	clickButtonText(root, '编辑', 0);
	await settle();
	assert.ok(view.editor);
	view.editorFields.nameInput.value = '不应保存的名称';
	clickButtonText(root, '取消');
	await settle();
	assert.equal(view.editor, null);
	assert.equal(view.hasUnsavedChanges(), false);
	assert.match(textOf(root), /改写订单/);
	assert.doesNotMatch(textOf(root), /不应保存的名称/);
});

await test('Flow 列表与详情展示请求改写状态、规则结果和前后差异', async function() {
	const flow = {
		...makeLightFlow('rewrite-flow'),
		method: 'PUT',
		host: 'other.example.com',
		path: '/api/changed?q=1',
		status: 200,
		rewritten: true,
		request_headers: { 'X-New': [ '1' ], 'X-Old': [ 'b' ] },
		response_headers: {},
		request_body_sample: Buffer.from('{"name":"server"}').toString('base64'),
		response_body_sample: '',
		request_rewrite: {
			body_modified: true,
			rules: [
				{ id: 'rule-a', name: '改写订单', outcome: 'applied' },
				{ id: 'rule-b', name: '受保护正文', outcome: 'skipped', message: '带 Trailer 的请求不支持正文修改' }
			],
			original: {
				host: 'example.com', method: 'POST', path: '/api?drop=1',
				request_headers: { 'X-Old': [ 'a', 'b' ] },
				request_body_sample: Buffer.from('{"name":"client"}').toString('base64'),
				request_body_bytes: 16
			}
		}
	};
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			get_flow: function() { return { result: { flow: flow } }; },
			get_flow_content: function() { return { result: { protocol_content: [], protocol_content_truncated: false } }; }
		})
	});
	const view = makeView(env, 'flows');
	const root = view.render({ status: {}, config: {}, flows: [ flow ] });
	env.document.body.appendChild(root);
	assert.match(textOf(root.querySelector('[data-flow-id="rewrite-flow"]')), /已改写/);
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.match(textOf(view.detailPanels.overview), /请求修改/);
	assert.match(textOf(view.detailPanels.overview), /已改写/);
	assert.match(textOf(view.detailPanels.overview), /已应用/);
	assert.match(textOf(view.detailPanels.overview), /已跳过/);
	assert.match(textOf(view.detailPanels.overview), /带 Trailer 的请求不支持正文修改/);
	const requestText = textOf(view.detailPanels.request);
	assert.match(requestText, /请求修改差异/);
	assert.match(requestText, /请求行/);
	assert.match(requestText, /请求头/);
	assert.match(requestText, /请求正文/);
	assert.match(requestText, /example\.com/);
	assert.match(requestText, /other\.example\.com/);
	assert.match(requestText, /client/);
	assert.match(requestText, /server/);
	assert.ok(view.detailPanels.request.querySelector('.cp-diff-section'), '应使用现有差异组件展示改写差异');
});

await test('独立 Web 路由导航对未保存页面提供离开守卫', function() {
	const source = read(WEB_DIR + '/app.js');
	assert.match(source, /function canLeaveCurrentView\(\)/);
	assert.match(source, /hasUnsavedChanges\(\)/);
	assert.match(source, /window\.confirm\('当前页面有未保存的修改，确定离开吗？'\)/);
	assert.match(source, /destroy\(\)/);
	const css = read(WEB_DIR + '/app.css');
	assert.match(css, /\.cp-rewrite-compare\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)\s+minmax\(0,\s*1fr\)/);
	assert.match(css, /@media \(max-width: 720px\)\s*\{[\s\S]*\.cp-rewrite-compare\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
});

// ========== LuCI 基础设置页 ==========

await test('LuCI 基础设置在运行中展示服务状态、Web 与配置', async function() {
	const basic = basicFixture();
	const env = createBasicEnv({ respond: { get_basic: function() { return { result: basic }; } } });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.ok(rendered.loaded.basic);
	for (const action of [ 'handleSave', 'handleSaveApply', 'handleReset' ])
		assert.equal(instance[action], null, '必须关闭 LuCI 默认操作：' + action);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('服务运行中') >= 0);
	assert.ok(text.indexOf('默认不随系统启动，设备重启后保持关闭') >= 0,
		'应提示服务不会设置开机自启');
	assert.ok(basicButton(instance.root, '停止服务'));
	assert.equal(basicButton(instance.root, '启动服务'), undefined);
	assert.ok(basicButton(instance.root, '刷新状态'));
	assert.ok(instance.serviceRestartButton, '运行态应始终提供常驻重启入口');
	assert.equal(instance.serviceRestartButton.disabled, false);
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'button' && luciTextOf(node) === '重启服务';
	}).length, 1, '健康运行态应只提供一个主重启入口');
	assert.equal(instance.serviceInput, undefined, '不得保留旧的服务开关字段');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.attrs && node.attrs.id === 'cp-basic-service';
	}).length, 0, '不得渲染旧的服务开关');
	assert.equal(instance.captureInput.checked, true);
	assert.equal(instance.listenInput.value, ':9876');
	assert.equal(instance.usernameInput.value, 'admin');
	assert.equal(instance.passwordInput.value, '', '已存密码不得回显');
	assert.equal(instance.passwordInput.attrs.type, 'password');
	assert.ok(text.indexOf('当前状态：已设置') >= 0);
	assert.ok(text.indexOf('独立 Web 控制台') >= 0);
	assert.ok(text.indexOf('0.0.0.0:9876') >= 0, '应显示实际监听地址');
	assert.ok(text.indexOf('打开独立 Web') >= 0);
	const link = luciFindAll(instance.root, function(node) {
		return node.tag === 'a' && luciTextOf(node).indexOf('打开独立 Web') >= 0;
	})[0];
	assert.ok(link);
	assert.equal(link.attrs.href, 'http://192.168.1.1:9876/');
	assert.equal(link.attrs.target, '_blank');
	assert.equal(link.attrs.rel, 'noopener noreferrer');
	assert.equal(basicButton(instance.root, '保存更改').disabled, true, '干净状态保存应禁用');
	assert.equal(basicButton(instance.root, '撤销修改').disabled, true, '干净状态撤销应禁用');
	assert.ok(text.indexOf('没有未保存的修改') >= 0);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }), [ 'service_status', 'get_basic' ]);
	assert.equal(env.notifications.length, 0, '首屏加载不应弹出通知');
});

await test('LuCI 基础设置读取失败后在页内重试', async function() {
	let getCalls = 0;
	const env = createBasicEnv({ respond: {
		get_basic: function() {
			getCalls++;
			if (getCalls === 1)
				return { error: { code: 'internal_error', message: '配置读取失败' } };
			return { result: basicFixture() };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.equal(rendered.loaded.service.running, true);
	assert.equal(rendered.loaded.basic, null);
	let text = luciTextOf(instance.root);
	assert.ok(text.indexOf('服务运行中') >= 0, '配置读取失败时仍应显示真实服务状态');
	assert.ok(text.indexOf('基础设置读取失败') >= 0);
	assert.ok(text.indexOf('配置读取失败') >= 0);
	assert.equal(text.indexOf('internal_error'), -1, '页面不应显示内部错误码');
	assert.ok(basicButton(instance.root, '停止服务'), '读取配置失败时仍可停止服务');
	assert.ok(basicButton(instance.root, '刷新状态'));
	assert.equal(basicButton(instance.root, '保存更改'), undefined);
	assert.equal(instance.captureInput, undefined, '读取失败不应构建设置表单');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'a' && luciTextOf(node).indexOf('打开独立 Web') >= 0;
	}).length, 0, '读取失败不应显示可能过期的 Web 入口');
	const retry = basicButton(instance.root, '重试');
	assert.ok(retry, '读取错误应提供重试按钮');
	retry.attrs.click();
	await settle(6);
	assert.equal(getCalls, 2);
	text = luciTextOf(instance.root);
	assert.equal(text.indexOf('基础设置读取失败'), -1);
	assert.equal(instance.listenInput.value, ':9876');
	assert.equal(instance.serviceBlock.attrs.tabindex, '-1', '服务状态块应可通过程序聚焦');
	assert.equal(instance.serviceBlock.focused, true, '刷新完成后键盘焦点应回到服务状态块');
	assert.equal(env.reloads.length, 0, '页内重试不得整页 reload');
});

await test('LuCI 服务已停止时只查询状态并提供启动入口', async function() {
	let getCalls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: false, active: false } }; },
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		}
	} });
	const rendered = await renderBasic(env);
	assert.equal(rendered.loaded.basic, null);
	assert.equal(getCalls, 0, '服务关闭时不得启动 Go 读取配置');
	assert.deepEqual(env.calls.map(function(call) { return call.method; }), [ 'service_status' ]);
	assert.equal(rendered.instance.captureInput, undefined, '服务关闭时不应构建设置表单');
	assert.equal(rendered.instance.listenInput, undefined);
	const text = luciTextOf(rendered.instance.root);
	assert.ok(text.indexOf('服务已停止') >= 0);
	assert.ok(text.indexOf('默认不随系统启动，设备重启后保持关闭') >= 0);
	assert.ok(text.indexOf('启动服务后可读取并修改基础设置') >= 0,
		'应说明配置基础设置的前提');
	assert.ok(basicButton(rendered.instance.root, '启动服务'));
	assert.ok(basicButton(rendered.instance.root, '刷新状态'));
	assert.equal(basicButton(rendered.instance.root, '停止服务'), undefined);
	assert.equal(basicButton(rendered.instance.root, '保存更改'), undefined);
	assert.equal(luciFindAll(rendered.instance.root, function(node) {
		return node.tag === 'h3' && luciTextOf(node) === '独立 Web 控制台';
	}).length, 0, '停止状态不显示 Web 状态区');
	assert.equal(basicByClass(rendered.instance.root, 'cp-overview-single').length, 1,
		'只有一个服务块时概览应占满整行');
	assert.equal(env.notifications.length, 0);
});

await test('LuCI 服务状态读取失败时可以页内重试', async function() {
	let calls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			calls++;
			if (calls === 1)
				return { error: { code: 'service_unavailable', message: '服务脚本不可用' } };
			return { result: { running: false, active: false } };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.equal(rendered.loaded.service, null);
	let text = luciTextOf(instance.root);
	assert.ok(text.indexOf('无法确认服务状态') >= 0);
	assert.ok(text.indexOf('服务脚本不可用') >= 0);
	assert.equal(text.indexOf('service_unavailable'), -1, '页面不应显示内部错误码');
	assert.equal(basicButton(instance.root, '启动服务'), undefined);
	assert.equal(basicButton(instance.root, '停止服务'), undefined);
	assert.ok(basicButton(instance.root, '重试'));
	basicButton(instance.root, '重试').attrs.click();
	await settle(6);
	assert.equal(calls, 2);
	text = luciTextOf(instance.root);
	assert.ok(text.indexOf('服务已停止') >= 0);
	assert.equal(env.reloads.length, 0, '状态重试不得整页 reload');
});

await test('LuCI 后台实例残留时显示服务未就绪且不读取配置', async function() {
	let getCalls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: false, active: true } }; },
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('服务未就绪（后台实例存在）') >= 0);
	assert.equal(text.indexOf('服务已停止'), -1, '残留实例不得显示为已停止');
	assert.equal(getCalls, 0, '后台实例未清理时不得读取基础设置');
	assert.equal(instance.listenInput, undefined);
	assert.ok(basicButton(instance.root, '启动服务'));
	assert.ok(basicButton(instance.root, '停止服务'));
	assert.ok(basicButton(instance.root, '刷新状态'));
	assert.ok(text.indexOf('清理残留') >= 0, '应说明启动会先清理残留');
});

await test('LuCI 启动服务时显示进度，就绪后加载基础设置', async function() {
	let running = false;
	let getCalls = 0;
	let held = null;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			if (held) {
				const pending = held;
				held = null;
				return pending.promise;
			}
			return { result: { running: running, active: running } };
		},
		service_start: function() {
			running = true;
			return { result: { started: true } };
		},
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.equal(instance.serviceRunning, false);
	const pending = deferred();
	held = pending;
	basicButton(instance.root, '启动服务').attrs.click();
	await settle(3);
	assert.equal(held, null, '启动后应轮询服务状态');
	assert.ok(luciTextOf(instance.root).indexOf('正在启动服务…') >= 0);
	assert.equal(basicButton(instance.root, '启动服务').disabled, true,
		'启动过程中必须禁用重复启动');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'h3' && luciTextOf(node) === '独立 Web 控制台';
	}).length, 0, '启动过程中不得显示可能过期的 Web 状态');
	assert.equal(instance.listenInput, undefined, '启动过程中不得显示配置表单');
	pending.resolve({ result: { running: true, active: true } });
	await waitFor(function() { return instance.serviceRunning && instance.store && !instance.busy; });
	assert.equal(instance.serviceRunning, true);
	assert.ok(instance.store, '启动就绪后应保存基础设置');
	assert.equal(getCalls, 1);
	assert.equal(instance.captureInput.checked, true);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }),
		[ 'service_status', 'service_start', 'service_status', 'get_basic' ]);
	assert.equal(instance.serviceBlock.focused, true, '启动完成后键盘焦点应回到服务状态块');
	assert.equal(env.notifications.length, 0, '启动结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 清理残留并启动时显示专用进度，管理接口未就绪会自动重试', async function() {
	let running = false;
	let active = true;
	let getCalls = 0;
	let held = null;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			if (held) {
				const pending = held;
				held = null;
				return pending.promise;
			}
			return { result: { running: running, active: active } };
		},
		service_start: function() {
			running = true;
			active = true;
			return { result: { started: true, pending: true } };
		},
		get_basic: function() {
			getCalls++;
			if (getCalls === 1)
				return { error: { code: 'not_ready', message: 'manager 尚未就绪' } };
			return { result: basicFixture() };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.ok(luciTextOf(instance.root).indexOf('服务未就绪（后台实例存在）') >= 0);
	const pending = deferred();
	held = pending;
	basicButton(instance.root, '启动服务').attrs.click();
	await settle(3);
	assert.equal(held, null);
	assert.ok(luciTextOf(instance.root).indexOf('正在清理残留并启动服务…') >= 0);
	assert.equal(basicButton(instance.root, '启动服务').disabled, true);
	pending.resolve({ result: { running: true, active: true } });
	await waitFor(function() { return instance.serviceRunning && instance.store && !instance.busy; });
	assert.equal(getCalls, 2);
	assert.ok(instance.store);
	assert.equal(instance.serviceRunning, true);
	assert.equal(env.notifications.length, 0, '启动结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 停止服务需确认，并等待运行与残留实例全部清理', async function() {
	let running = true;
	let active = true;
	let stopChecks = 0;
	let getCalls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			if (stopChecks > 0) {
				stopChecks++;
				if (stopChecks >= 3)
					active = false;
			}
			return { result: { running: running, active: active } };
		},
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		},
		service_stop: function() {
			running = false;
			stopChecks = 1;
			return { result: { stopping: true } };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.equal(getCalls, 1);
	basicButton(instance.root, '停止服务').attrs.click();
	assert.equal(env.modals.length, 1);
	assert.ok(luciTextOf(env.modals[0].content).indexOf('停止服务') >= 0);
	assert.equal(env.calls.filter(function(call) { return call.method === 'service_stop'; }).length, 0,
		'确认前不得停止服务');
	modalButton(env, '取消').attrs.click();
	assert.equal(env.modalState.closed, 1);
	assert.equal(env.calls.filter(function(call) { return call.method === 'service_stop'; }).length, 0);
	assert.equal(instance.serviceRunning, true);

	basicButton(instance.root, '停止服务').attrs.click();
	assert.equal(env.modals.length, 2);
	modalButton(env, '停止服务').attrs.click();
	await settle(3);
	assert.equal(instance.busy, true);
	assert.ok(luciTextOf(instance.root).indexOf('正在停止服务…') >= 0);
	assert.equal(basicButton(instance.root, '停止服务').disabled, true,
		'停止过程中必须禁用重复操作');
	assert.ok(luciTextOf(instance.root).indexOf('更新中') >= 0, '停止过程中 Web 块应显示更新中占位');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'a' && luciTextOf(node).indexOf('打开独立 Web') >= 0;
	}).length, 0, '停止过程中不得保留可能过期的 Web 入口');
	assert.equal(instance.listenInput, undefined, '停止过程中不得显示配置表单');
	await waitFor(function() { return !instance.busy && !instance.serviceRunning && !instance.serviceActive; });
	assert.equal(running, false);
	assert.equal(active, false);
	assert.equal(instance.serviceRunning, false);
	assert.equal(instance.store, null);
	assert.equal(getCalls, 1, '停止服务不得再读取基础设置');
	assert.equal(stopChecks, 3, '必须轮询到残留实例也退出');
	assert.deepEqual(env.calls.map(function(call) { return call.method; }),
		[ 'service_status', 'get_basic', 'service_stop', 'service_status', 'service_status' ]);
	assert.ok(luciTextOf(instance.root).indexOf('服务已停止') >= 0);
	assert.ok(basicButton(instance.root, '启动服务'));
	assert.equal(basicButton(instance.root, '停止服务'), undefined);
	assert.equal(instance.serviceBlock.focused, true, '停止完成后键盘焦点应回到服务状态块');
	assert.equal(env.notifications.length, 0, '停止结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 停止未保存修改的服务时提示丢弃，失败后保留草稿', async function() {
	let getCalls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: true, active: true } }; },
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		},
		service_stop: function() {
			return { error: { code: 'service_unavailable', message: '停止服务暂不可用' } };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	setBasicField(instance, 'listen', ':9888');
	setBasicCapture(instance, false);
	assert.equal(basicButton(instance.root, '保存更改').disabled, false);
	basicButton(instance.root, '停止服务').attrs.click();
	assert.ok(luciTextOf(env.modals[env.modals.length - 1].content).indexOf('未保存') >= 0,
		'停止会丢弃草稿时必须提示');
	modalButton(env, '取消').attrs.click();
	assert.equal(instance.listenInput.value, ':9888');
	assert.equal(instance.captureInput.checked, false);
	assert.equal(basicButton(instance.root, '保存更改').disabled, false);
	assert.equal(instance.serviceRunning, true);

	basicButton(instance.root, '停止服务').attrs.click();
	modalButton(env, '停止服务').attrs.click();
	await waitFor(function() { return !instance.busy && !!instance.serviceError; });
	assert.equal(instance.serviceRunning, true);
	assert.ok(instance.store);
	assert.ok(instance.draft, '停止失败后必须保留未保存草稿');
	assert.ok(luciTextOf(instance.root).indexOf('停止服务失败') >= 0);
	assert.ok(luciTextOf(instance.root).indexOf('停止服务暂不可用') >= 0);
	assert.equal(luciTextOf(instance.root).indexOf('service_unavailable'), -1,
		'页面不应显示内部错误码');
	assert.equal(instance.listenInput.value, ':9888', '失败后应恢复草稿输入');
	assert.equal(instance.captureInput.checked, false);
	assert.equal(basicButton(instance.root, '保存更改').disabled, false);
	assert.equal(getCalls, 1);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }),
		[ 'service_status', 'get_basic', 'service_stop', 'service_status' ]);
});

await test('LuCI 启动失败后同步状态并显示页内恢复入口', async function() {
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: false, active: false } }; },
		service_start: function() {
			return { error: { code: 'service_start_failed', message: '初始化脚本返回错误' } };
		}
	} });
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	basicButton(instance.root, '启动服务').attrs.click();
	await waitFor(function() { return !instance.busy && !!instance.serviceError; });
	assert.equal(instance.serviceRunning, false);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('启动服务失败') >= 0);
	assert.ok(text.indexOf('初始化脚本返回错误') >= 0);
	assert.ok(text.indexOf('系统日志') >= 0, '失败后应指引查看系统日志');
	assert.equal(text.indexOf('service_start_failed'), -1, '页面不应显示内部错误码');
	assert.ok(basicButton(instance.root, '启动服务'));
	assert.ok(basicButton(instance.root, '刷新状态'));
	assert.equal(env.notifications.length, 0, '失败信息应在操作处就地显示，不以 toast 重复');
	assert.deepEqual(env.calls.map(function(call) { return call.method; }),
		[ 'service_status', 'service_start', 'service_status' ]);
});

await test('LuCI 服务启停等待覆盖 init 停止预算并在完成后恢复超时', async function() {
	const init = read(INIT);
	const managerWait = Number((init.match(/MANAGER_STOP_WAIT_SECONDS=(\d+)/) || [])[1]);
	const guardWait = Number((init.match(/GUARD_CLEANUP_WAIT_SECONDS=(\d+)/) || [])[1]);
	const termTimeout = Number((init.match(/TERM_TIMEOUT_SECONDS=(\d+)/) || [])[1]);
	const timeout = Number((read(BASIC).match(/SERVICE_CONTROL_WAIT_SECONDS = (\d+)/) || [])[1]);
	assert.ok(Number.isFinite(managerWait) && Number.isFinite(guardWait) && Number.isFinite(termTimeout),
		'未找到 init 停止等待常量');
	assert.ok(timeout > managerWait + guardWait + termTimeout,
		'服务启停等待未覆盖 init 停止与 procd 强制终止预算');
	assert.match(read(BASIC),
		/var SERVICE_CONTROL_ATTEMPTS = Math\.ceil\(SERVICE_CONTROL_WAIT_SECONDS \* 1000 \/ SERVICE_READY_POLL_MS\);/,
		'状态轮询窗口必须由覆盖 init 停止与 procd 终止预算的等待时间推导');

	let started = false;
	let enteredStart;
	let resolveStart;
	const startEntered = new Promise(function(resolve) { enteredStart = resolve; });
	const startResponse = new Promise(function(resolve) { resolveStart = resolve; });
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: started, active: started } }; },
		service_start: function() {
			enteredStart();
			return startResponse;
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const rendered = await renderBasic(env);
	const starting = rendered.instance.startService();
	await startEntered;
	assert.equal(env.L.env.rpctimeout, timeout, '启动 RPC 必须使用显式超时');
	started = true;
	resolveStart({ result: { started: true } });
	await starting;
	assert.equal(Object.prototype.hasOwnProperty.call(env.L.env, 'rpctimeout'), false, '启动完成后必须恢复原超时');
	assert.equal(rendered.instance.serviceRunning, true);
});

await test('LuCI 停止服务超时后恢复原超时并同步状态', async function() {
	const timeout = Number((read(BASIC).match(/SERVICE_CONTROL_WAIT_SECONDS = (\d+)/) || [])[1]);
	let enteredStop;
	let rejectStop;
	const stopEntered = new Promise(function(resolve) { enteredStop = resolve; });
	const stopResponse = new Promise(function(_, reject) { rejectStop = reject; });
	const env = createBasicEnv({ respond: {
		service_status: function() { return { result: { running: true, active: true } }; },
		get_basic: function() { return { result: basicFixture() }; },
		service_stop: function() {
			enteredStop();
			return stopResponse;
		}
	} });
	env.L.env.rpctimeout = 30;
	const rendered = await renderBasic(env);
	const stopping = rendered.instance.stopService();
	await stopEntered;
	assert.equal(env.L.env.rpctimeout, timeout, '停止 RPC 必须使用显式超时');
	rejectStop(new Error('服务停止响应超时'));
	await stopping;
	assert.equal(env.L.env.rpctimeout, 30, '停止结束后必须恢复原超时');
	assert.equal(rendered.instance.serviceRunning, true);
	assert.ok(rendered.instance.store);
	assert.ok(luciTextOf(rendered.instance.root).indexOf('服务停止响应超时') >= 0);
	assert.equal(env.notifications.length, 0);
});

await test('LuCI 服务等待使用截止时间，过期后不再继续轮询', async function() {
	let statusCalls = 0;
	const downEnv = createBasicEnv({ respond: {
		service_status: function() {
			statusCalls++;
			return { result: { running: false, active: false } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const down = (await renderBasic(downEnv)).instance;
	const downBefore = statusCalls;
	await assert.rejects(down.waitForService(10, Date.now() - 1), /等待服务就绪超时/);
	assert.equal(statusCalls, downBefore + 1, '等待服务截止后不得继续轮询');

	statusCalls = 0;
	const upEnv = createBasicEnv({ respond: {
		service_status: function() {
			statusCalls++;
			return { result: { running: true, active: true } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const up = (await renderBasic(upEnv)).instance;
	const upBefore = statusCalls;
	await assert.rejects(up.waitForServiceStop(10, Date.now() - 1), /等待服务停止超时/);
	assert.equal(statusCalls, upBefore + 1, '等待停止截止后不得继续轮询');

	let failBasic = false;
	let basicCalls = 0;
	const basicEnv = createBasicEnv({ respond: {
		get_basic: function() {
			basicCalls++;
			return failBasic
				? { error: { code: 'internal_error', message: '配置仍不可读' } }
				: { result: basicFixture() };
		}
	} });
	const waited = (await renderBasic(basicEnv)).instance;
	const basicBefore = basicCalls;
	failBasic = true;
	await assert.rejects(waited.waitForBasic(10, Date.now() - 1), /配置仍不可读/);
	assert.equal(basicCalls, basicBefore + 1, '等待配置截止后不得继续轮询');
});

await test('LuCI 保存基础设置会裁剪输入并区分立即生效项', async function() {
	const old = basicFixture();
	const env = createBasicEnv({
		respond: {
			get_basic: function() { return { result: old }; },
			apply_basic: function(expected, capture, web) {
				return { result: {
					revision: expected + 1,
					capture_enabled: capture,
					web: { listen: web.listen, username: web.username, password_set: old.web.password_set },
					web_status: Object.assign({}, old.web_status)
				} };
			}
		}
	});
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	assert.equal(instance.passwordInput.value, '');
	setBasicCapture(instance, false);
	setBasicField(instance, 'listen', ' :9876 ');
	setBasicField(instance, 'username', ' admin ');
	assert.ok(luciTextOf(instance.root).indexOf('有未保存的修改') >= 0);
	assert.equal(basicButton(instance.root, '保存更改').disabled, false);
	assert.equal(basicButton(instance.root, '撤销修改').disabled, false);
	await instance.save();
	const applyCalls = env.calls.filter(function(call) { return call.method === 'apply_basic'; });
	assert.equal(applyCalls.length, 1);
	assert.deepEqual(applyCalls[0].args, [ 1, false, { listen: ':9876', username: 'admin', password: '' } ]);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('基础设置已保存') >= 0, '保存结果应持续显示');
	assert.ok(text.indexOf('全局捕获已关闭，立即生效。') >= 0);
	assert.equal(text.indexOf('独立 Web 会话已失效'), -1, '未改凭据不应提示会话失效');
	assert.equal(text.indexOf('需要重启服务'), -1, '未改监听不应提示重启');
	assert.equal(instance.saveOutcome.type, 'success');
	assert.equal(instance.saveOutcome.needsRestart, false);
	assert.equal(env.notifications.length, 0, '保存成功不再弹全局通知');
	assert.equal(instance.saveFeedbackNode.focused, true, '保存成功反馈应获得焦点');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'button' && luciTextOf(node) === '重启服务';
	}).length, 1, '无待重启项时只保留运行态常驻重启入口');
	assert.equal(instance.listenInput.value, ':9876');
	assert.equal(instance.usernameInput.value, 'admin');
	assert.equal(instance.passwordInput.value, '', '保存重绘后密码仍不回显');
	assert.equal(instance.draft, null);
	assert.equal(basicButton(instance.root, '保存更改').disabled, true);
});

await test('LuCI 保存监听与密码后提示会话失效和需要重启', async function() {
	const old = basicFixture();
	const applyCalls = [];
	const env = createBasicEnv({
		respond: {
			get_basic: function() { return { result: old }; },
			apply_basic: function(expected, capture, web) {
				applyCalls.push([ expected, capture, web ]);
				return { result: {
					revision: expected + 1,
					capture_enabled: capture,
					web: { listen: web.listen, username: web.username, password_set: true },
					web_status: {
						running: true,
						listen: old.web.listen,
						bound_listen: old.web_status.bound_listen,
						last_error: '',
						restart_required: true
					}
				} };
			}
		}
	});
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	setBasicField(instance, 'listen', '0.0.0.0:9999');
	setBasicField(instance, 'password', 'new-password-123');
	await instance.save();
	assert.deepEqual(applyCalls[0], [ 1, true, {
		listen: '0.0.0.0:9999',
		username: 'admin',
		password: 'new-password-123'
	} ]);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('独立 Web 管理员凭据已更新，现有独立 Web 会话已失效。') >= 0);
	assert.ok(text.indexOf('Web 监听地址需要重启服务后生效。') >= 0);
	assert.equal(instance.saveOutcome.type, 'warning');
	assert.equal(instance.saveOutcome.needsRestart, true);
	assert.ok(text.indexOf('当前实例监听') >= 0 && text.indexOf(':9876') >= 0);
	assert.ok(text.indexOf('已保存的监听地址') >= 0 && text.indexOf('0.0.0.0:9999') >= 0);
	assert.ok(luciFindAll(instance.root, function(node) {
		return node.tag === 'button' && luciTextOf(node) === '重启服务';
	}).length > 0, '需要重启时应提供重启入口');
	assert.equal(instance.passwordInput.value, '');
	assert.equal(instance.store.revision, 2);
	assert.equal(instance.store.web_status.restart_required, true);
	assert.equal(env.calls.some(function(call) {
		return call.method === 'service_stop' || call.method === 'service_start';
	}), false, '保存后不得自动重启');
	assert.equal(env.notifications.length, 0, '保存成功不再弹全局通知');
});

await test('LuCI 监听恢复为正在生效的地址时撤销重启提示', async function() {
	const initial = basicFixture();
	initial.web.listen = ':12345';
	initial.web_status.restart_required = true;
	const env = createBasicEnv({ respond: {
		get_basic: () => ({ result: initial }),
		apply_basic: () => ({ result: basicFixture({ revision: 2 }) })
	} });
	const { instance } = await renderBasic(env);
	assert.match(luciTextOf(instance.root), /待重启/);
	setBasicField(instance, 'listen', ':9876');
	await instance.save();
	assert.doesNotMatch(luciTextOf(instance.root), /待重启/);
	assert.equal(instance.saveOutcome.needsRestart, false);
	assert.equal(instance.store.web.listen, ':9876');
	assert.equal(luciFindAll(instance.root, function(node) {
		return node.tag === 'button' && luciTextOf(node) === '重启服务';
	}).length, 1, '恢复监听后应只保留运行态常驻重启入口');
});

await test('LuCI 只读权限下禁用写操作，仍可查看和刷新', async function() {
	const env = createBasicEnv({ readOnly: true, respond: { get_basic: () => ({ result: basicFixture() }) } });
	const { instance } = await renderBasic(env);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('只读') >= 0, '只读模式应有说明');
	assert.equal(text.indexOf('可修改配置，或停止、重启服务。'), -1,
		'只读说明不得暗示可以修改或启停服务');
	assert.ok(text.indexOf('当前账号只读，仅可查看服务状态与配置。') >= 0);
	assert.ok(instance.saveButton.disabled);
	assert.ok(instance.listenInput.disabled);
	assert.ok(instance.usernameInput.disabled);
	assert.ok(instance.passwordInput.disabled);
	assert.equal(basicButton(instance.root, '停止服务').disabled, true, '只读权限下服务操作必须禁用');
	assert.equal(instance.serviceRestartButton.disabled, true, '只读权限下服务重启必须禁用');
	assert.equal(basicButton(instance.root, '保存更改').disabled, true);
	assert.equal(basicButton(instance.root, '撤销修改').disabled, true);
	assert.equal(basicButton(instance.root, '刷新状态').disabled, false, '只读仍可刷新状态');
	await instance.save();
	await instance.startService();
	await instance.stopService();
	assert.equal(env.calls.length, 2, '只读权限下方法入口也不得写入或启停服务');
});

await test('LuCI 停止态只读仍显示只读说明并禁用服务操作', async function() {
	let getCalls = 0;
	const env = createBasicEnv({ readOnly: true, respond: {
		service_status: function() { return { result: { running: false, active: false } }; },
		get_basic: function() {
			getCalls++;
			return { result: basicFixture() };
		}
	} });
	const { instance } = await renderBasic(env);
	assert.equal(getCalls, 0, '停止态不得读取基础设置');
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('只读模式') >= 0, '停止态也应显示只读说明');
	assert.equal(text.indexOf('启动服务后可读取并修改基础设置。'), -1,
		'停止态只读说明不得暗示可以启动或修改');
	assert.ok(text.indexOf('当前账号只读。') >= 0);
	assert.equal(basicButton(instance.root, '启动服务').disabled, true);
	assert.equal(basicButton(instance.root, '刷新状态').disabled, false);
	assert.equal(instance.serviceRestartButton, undefined);
	assert.equal(env.notifications.length, 0);
});

await test('LuCI 仅修改用户名时提示会话失效但不要求重启', async function() {
	const old = basicFixture();
	const applyCalls = [];
	const env = createBasicEnv({
		respond: {
			get_basic: function() { return { result: old }; },
			apply_basic: function(expected, capture, web) {
				applyCalls.push(web);
				return { result: {
					revision: expected + 1,
					capture_enabled: capture,
					web: { listen: web.listen, username: web.username, password_set: old.web.password_set },
					web_status: Object.assign({}, old.web_status)
				} };
			}
		}
	});
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	setBasicField(instance, 'username', 'new-admin');
	await instance.save();
	assert.deepEqual(applyCalls[0], { listen: ':9876', username: 'new-admin', password: '' });
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('独立 Web 管理员凭据已更新，现有独立 Web 会话已失效。') >= 0);
	assert.equal(text.indexOf('需要重启服务'), -1, '仅用户名变更不应提示重启');
	assert.equal(instance.saveOutcome.needsRestart, false);
});

await test('LuCI 保存版本冲突时保留草稿并可重新加载最新配置', async function() {
	const initial = basicFixture();
	const fresh = {
		revision: 5,
		capture_enabled: false,
		web: { listen: ':10000', username: 'fresh', password_set: false },
		web_status: {
			running: false,
			listen: ':10000',
			bound_listen: '',
			last_error: 'bind failed',
			restart_required: true
		}
	};
	let getCalls = 0;
	let applyCalls = 0;
	const env = createBasicEnv({
		respond: {
			get_basic: function() {
				getCalls++;
				return { result: getCalls === 1 ? initial : fresh };
			},
			apply_basic: function() {
				applyCalls++;
				return { error: { code: 'revision_conflict', message: '配置版本已变化' } };
			}
		}
	});
	const rendered = await renderBasic(env);
	const instance = rendered.instance;
	setBasicCapture(instance, false);
	setBasicField(instance, 'listen', ':9999');
	await instance.save();
	assert.equal(applyCalls, 1, '冲突后不应自动重试 apply_basic');
	assert.equal(getCalls, 2, '冲突后应重新 get_basic');
	assert.deepEqual(env.calls.map(function(call) { return call.method; }),
		[ 'service_status', 'get_basic', 'apply_basic', 'get_basic' ]);
	assert.equal(instance.store.revision, 5);
	assert.equal(instance.listenInput.value, ':9999', '冲突后必须保留用户输入');
	assert.equal(instance.usernameInput.value, 'admin');
	assert.equal(instance.captureInput.checked, false);
	assert.ok(instance.conflict && instance.conflict.latestReady);
	assert.equal(instance.saveButton.disabled, true, '冲突未解决前保存必须禁用');
	let text = luciTextOf(instance.root);
	assert.ok(text.indexOf('配置版本已变化') >= 0);
	assert.ok(basicButton(instance.root, '重新加载最新配置'));
	assert.ok(basicButton(instance.root, '覆盖最新配置并重试'));
	const reload = basicButton(instance.root, '重新加载最新配置');
	reload.attrs.click();
	await settle(3);
	text = luciTextOf(instance.root);
	assert.equal(instance.listenInput.value, ':10000');
	assert.equal(instance.usernameInput.value, 'fresh');
	assert.equal(instance.conflict, null);
	assert.equal(instance.draft, null);
	assert.equal(text.indexOf('配置版本已变化'), -1);
	assert.equal(basicButton(instance.root, '保存更改').disabled, true);
	assert.equal(env.calls.some(function(call) {
		return call.method === 'get_config' || call.method === 'apply_config';
	}), false, '基础设置页不得调用旧业务方法');
	assert.equal(instance.busy, false);
});

await test('LuCI 基础设置入口链接按实际监听与当前 LuCI 主机推导', async function() {
	const scenarios = [
		{ hostname: '192.168.1.1', bound: '0.0.0.0:9876', href: 'http://192.168.1.1:9876/' },
		{ hostname: '192.168.1.1', bound: ':9876', href: 'http://192.168.1.1:9876/' },
		{ hostname: '192.168.1.1', bound: '10.0.0.5:9877', href: 'http://10.0.0.5:9877/' },
		{ hostname: '192.168.1.1', bound: '[2001:db8::1]:9878', href: 'http://[2001:db8::1]:9878/' },
		{ hostname: '127.0.0.1', bound: '127.0.0.1:9876', href: 'http://127.0.0.1:9876/' }
	];
	for (const scenario of scenarios) {
		const env = createBasicEnv({
			hostname: scenario.hostname,
			respond: {
				get_basic: function() {
					return { result: basicFixture({ web_status: {
						running: true,
						listen: scenario.bound,
						bound_listen: scenario.bound,
						last_error: '',
						restart_required: false
					} }) };
				}
			}
		});
		const { instance } = await renderBasic(env);
		const anchors = luciFindAll(instance.root, function(node) {
			return node.tag === 'a' && luciTextOf(node).indexOf('打开独立 Web') >= 0;
		});
		assert.equal(anchors.length, 1, scenario.bound + ' 应生成入口链接');
		assert.equal(anchors[0].attrs.href, scenario.href);
	}
});

await test('LuCI Web 控制台不可用时展示原因且不渲染入口', async function() {
	const scenarios = [
		{
			name: '未运行',
			hostname: '192.168.1.1',
			status: { running: false, listen: ':9876', bound_listen: '', last_error: '', restart_required: false },
			reason: 'Web 控制台尚未就绪'
		},
		{
			name: '启动失败',
			hostname: '192.168.1.1',
			status: {
				running: false, listen: ':9876', bound_listen: '',
				last_error: 'listen tcp: address already in use', restart_required: false
			},
			reason: 'Web 控制台启动失败'
		},
		{
			name: '无实际监听',
			hostname: '192.168.1.1',
			status: { running: true, listen: ':9876', bound_listen: '', last_error: '', restart_required: false },
			reason: 'Web 控制台当前监听地址无效，无法生成入口。'
		},
		{
			name: '监听端口非法',
			hostname: '192.168.1.1',
			status: {
				running: true, listen: ':9876', bound_listen: '192.168.1.1:0',
				last_error: '', restart_required: false
			},
			reason: 'Web 控制台当前监听地址无效，无法生成入口。'
		},
		{
			name: '回环监听但当前主机非回环',
			hostname: '192.168.1.1',
			status: {
				running: true, listen: '127.0.0.1:9876', bound_listen: '127.0.0.1:9876',
				last_error: '', restart_required: false
			},
			reason: 'Web 控制台仅监听回环地址，当前 LuCI 主机无法直接访问'
		},
		{
			name: '无法获取当前主机',
			hostname: '',
			status: {
				running: true, listen: ':9876', bound_listen: '0.0.0.0:9876',
				last_error: '', restart_required: false
			},
			reason: '无法获取当前 LuCI 主机名，无法生成入口。'
		}
	];
	for (const scenario of scenarios) {
		const env = createBasicEnv({
			hostname: scenario.hostname,
			respond: {
				get_basic: function() {
					return { result: basicFixture({ web_status: scenario.status }) };
				}
			}
		});
		const { instance } = await renderBasic(env);
		const anchors = luciFindAll(instance.root, function(node) {
			return node.tag === 'a' && luciTextOf(node).indexOf('打开独立 Web') >= 0;
		});
		const text = luciTextOf(instance.root);
		assert.equal(anchors.length, 0, scenario.name + ' 不应生成链接');
		assert.ok(text.indexOf(scenario.reason) >= 0,
			scenario.name + ' 应展示原因，实际: ' + text);
		if (scenario.status.last_error)
			assert.ok(text.indexOf(scenario.status.last_error) >= 0);
	}
});

await test('LuCI 校验常量与 Go 配置校验保持一致', function() {
	const go = read('internal/config/web.go');
	const js = read(BASIC);
	function goNumber(name) {
		const match = new RegExp(name + '\\s*=\\s*(\\d+)').exec(go);
		assert.ok(match, '缺少 Go 常量 ' + name);
		return Number(match[1]);
	}
	function jsNumber(name) {
		const match = new RegExp(name + '\\s*=\\s*(\\d+)').exec(js);
		assert.ok(match, '缺少前端常量 ' + name);
		return Number(match[1]);
	}
	assert.equal(jsNumber('WEB_USERNAME_MAX_BYTES'), goNumber('maxWebUsernameBytes'));
	assert.equal(jsNumber('WEB_PASSWORD_MIN_RUNES'), goNumber('minWebPasswordRunes'));
	assert.equal(jsNumber('WEB_PASSWORD_MAX_BYTES'), goNumber('maxWebPasswordBytes'));
	assert.equal(jsNumber('WEB_LISTEN_MAX_PORT'), 65535);
	assert.match(go, /port > 65535/, 'Go 监听端口上限应与前端一致');
	assert.match(js, /WEB_LISTEN_MIN_PORT = 0/, '监听端口允许 0');
});

await test('LuCI 未保存修改可撤销、恢复原值并触发离开提示', async function() {
	const env = createBasicEnv({ respond: { get_basic: function() { return { result: basicFixture() }; } } });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	assert.equal(env.window.listeners.beforeunload.length, 1);
	function leave() {
		const event = {
			prevented: false,
			returnValue: 'sentinel',
			preventDefault: function() { this.prevented = true; }
		};
		env.window.listeners.beforeunload[0](event);
		return { prevented: event.prevented, returnValue: event.returnValue };
	}
	assert.equal(leave().prevented, false);
	setBasicField(instance, 'listen', ':9999');
	assert.equal(instance.isDirty(), true);
	assert.ok(luciTextOf(root).indexOf('有未保存的修改') >= 0);
	assert.equal(basicButton(root, '保存更改').disabled, false);
	assert.equal(basicButton(root, '撤销修改').disabled, false);
	const dirtyLeave = leave();
	assert.equal(dirtyLeave.prevented, true);
	assert.equal(dirtyLeave.returnValue, '');
	assert.equal(env.calls.length, 2, '输入未提交时不得发送保存请求');

	setBasicField(instance, 'listen', ':9876');
	assert.equal(instance.isDirty(), false);
	assert.ok(luciTextOf(root).indexOf('没有未保存的修改') >= 0);
	assert.equal(basicButton(root, '保存更改').disabled, true);
	assert.equal(leave().prevented, false);

	setBasicField(instance, 'listen', ':9999');
	basicButton(root, '撤销修改').attrs.click();
	await settle(2);
	assert.equal(instance.listenInput.value, ':9876');
	assert.equal(instance.isDirty(), false);
	assert.equal(instance.draft, null);
	assert.equal(basicButton(root, '保存更改').disabled, true);
	assert.equal(env.calls.length, 2, '撤销修改不得发送服务或保存请求');
});

await test('LuCI 字段校验在失焦与提交时生效并聚焦首个无效项', async function() {
	const old = basicFixture();
	const successCalls = [];
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: old }; },
		apply_basic: function(expected, capture, web) {
			successCalls.push([ expected, capture, web ]);
			return { result: {
				revision: expected + 1,
				capture_enabled: capture,
				web: { listen: web.listen, username: web.username, password_set: true },
				web_status: Object.assign({}, old.web_status)
			} };
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	function checkListen(value, expected) {
		setBasicField(instance, 'listen', value);
		blurBasicField(instance, 'listen');
		const message = basicFieldError(root, 'listen');
		if (expected)
			assert.ok(message.indexOf(expected) >= 0, '监听 ' + value + ' 应提示 ' + expected + '，实际: ' + message);
		else
			assert.equal(message, '', '监听 ' + value + ' 不应报错');
	}
	checkListen('', '请输入');
	checkListen(':bad', '端口');
	checkListen('127.0.0.1:65536', '65535');
	checkListen('example.com:9876', 'localhost');
	checkListen('2001:db8::1:9876', 'host:port');
	checkListen(':9876', '');
	checkListen('0.0.0.0:0', '');
	checkListen('localhost:9876', '');
	checkListen('[2001:db8::1]:9876', '');

	setBasicField(instance, 'username', '');
	blurBasicField(instance, 'username');
	assert.ok(basicFieldError(root, 'username').indexOf('请输入') >= 0);
	setBasicField(instance, 'username', 'a'.repeat(65));
	blurBasicField(instance, 'username');
	assert.ok(basicFieldError(root, 'username').indexOf('64') >= 0);
	setBasicField(instance, 'username', 'bad\u0001');
	blurBasicField(instance, 'username');
	assert.ok(basicFieldError(root, 'username').indexOf('控制字符') >= 0);
	setBasicField(instance, 'username', 'admin');
	blurBasicField(instance, 'username');
	assert.equal(basicFieldError(root, 'username'), '');

	setBasicField(instance, 'password', '');
	blurBasicField(instance, 'password');
	assert.equal(basicFieldError(root, 'password'), '', '密码可选，留空不应报错');
	setBasicField(instance, 'password', 'abcdefg');
	blurBasicField(instance, 'password');
	assert.ok(basicFieldError(root, 'password').indexOf('8') >= 0);
	setBasicField(instance, 'password', '        ');
	blurBasicField(instance, 'password');
	assert.ok(basicFieldError(root, 'password').indexOf('空白') >= 0);
	setBasicField(instance, 'password', 'bad\u0001pass');
	blurBasicField(instance, 'password');
	assert.ok(basicFieldError(root, 'password').indexOf('控制字符') >= 0);
	setBasicField(instance, 'password', 'x'.repeat(73));
	blurBasicField(instance, 'password');
	assert.ok(basicFieldError(root, 'password').indexOf('72') >= 0);
	setBasicField(instance, 'password', '\u4f60'.repeat(24));
	blurBasicField(instance, 'password');
	assert.equal(basicFieldError(root, 'password'), '', '72 字节的 24 个非 ASCII 字符应合法');
	setBasicField(instance, 'password', '\u4f60'.repeat(25));
	blurBasicField(instance, 'password');
	assert.ok(basicFieldError(root, 'password').indexOf('72') >= 0);
	setBasicField(instance, 'password', 'new-password-123');
	blurBasicField(instance, 'password');
	assert.equal(basicFieldError(root, 'password'), '');

	setBasicField(instance, 'listen', ':9876');
	setBasicField(instance, 'username', '');
	setBasicField(instance, 'password', 'short');
	assert.equal(luciTextOf(root).indexOf('请修正以下字段后再保存'), -1,
		'失焦错误不应提前生成提交摘要');
	basicButton(root, '保存更改').attrs.click();
	await settle(2);
	assert.equal(successCalls.length, 0, '校验失败不得调用 apply_basic');
	let text = luciTextOf(root);
	assert.ok(text.indexOf('请修正以下字段后再保存：管理员用户名、管理员密码。') >= 0);
	assert.equal(instance.fieldInputs.username.focused, true, '应聚焦首个无效字段');
	assert.notEqual(instance.fieldInputs.password.focused || false, true);
	assert.equal(instance.fieldInputs.username.attrs['aria-invalid'], 'true');
	assert.equal(instance.fieldInputs.password.attrs['aria-invalid'], 'true');
	assert.equal(instance.fieldInputs.listen.attrs['aria-invalid'], undefined);
	assert.equal(instance.fieldErrors.username.attrs.role, 'alert', '字段错误应作为警报通告');

	setBasicField(instance, 'username', 'admin2');
	setBasicField(instance, 'password', 'new-password-123');
	text = luciTextOf(root);
	assert.equal(text.indexOf('请修正以下字段后再保存'), -1, '修正后提交摘要应消失');
	await instance.save();
	assert.equal(successCalls.length, 1);
	assert.deepEqual(successCalls[0], [ 1, true, {
		listen: ':9876', username: 'admin2', password: 'new-password-123'
	} ]);
});

await test('LuCI 字段空白裁剪遵循 Go TrimSpace 语义', async function() {
	const old = basicFixture();
	const applyCalls = [];
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: old }; },
		apply_basic: function(expected, capture, web) {
			applyCalls.push({ expected: expected, capture: capture, web: web });
			return { result: {
				revision: expected + 1,
				capture_enabled: capture,
				web: { listen: web.listen, username: web.username, password_set: true },
				web_status: Object.assign({}, old.web_status)
			} };
		}
	} });
	const { instance } = await renderBasic(env);
	setBasicField(instance, 'username', '\uFEFFadmin\u0085');
	setBasicField(instance, 'password', '\uFEFF'.repeat(8));
	await instance.save();
	assert.equal(applyCalls.length, 1, '与 Go 一致的空白语义不得阻断保存');
	assert.equal(applyCalls[0].web.username, '\uFEFFadmin',
		'BOM 不应被 JS trim 删除，U+0085 应与 Go 一样裁剪');
	assert.equal(applyCalls[0].web.password, '\uFEFF'.repeat(8),
		'全 BOM 密码对 Go 不是空白，前端不应提前拒绝');
});

await test('LuCI 保存中禁用编辑与重复提交，失败保留草稿', async function() {
	const old = basicFixture();
	const pending = deferred();
	let applyCalls = 0;
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: old }; },
		apply_basic: function() {
			applyCalls++;
			return pending.promise;
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	setBasicCapture(instance, false);
	setBasicField(instance, 'listen', ':9999');
	basicButton(root, '保存更改').attrs.click();
	await settle(2);
	assert.equal(applyCalls, 1);
	assert.equal(instance.busy, true);
	assert.equal(instance.activity, 'save');
	assert.equal(instance.captureInput.disabled, true);
	assert.equal(instance.listenInput.disabled, true);
	assert.equal(instance.usernameInput.disabled, true);
	assert.equal(instance.passwordInput.disabled, true);
	assert.equal(basicButton(root, '保存更改'), undefined);
	const saving = basicButton(root, '正在保存…');
	assert.ok(saving);
	assert.equal(saving.disabled, true);
	assert.equal(basicButton(root, '停止服务').disabled, true);
	assert.equal(basicButton(root, '刷新状态').disabled, true);
	assert.ok(luciTextOf(root).indexOf('正在保存基础设置') >= 0);

	saving.attrs.click();
	await instance.save();
	await settle(2);
	assert.equal(applyCalls, 1, '保存进行中必须阻止重复提交');
	const event = {
		prevented: false,
		returnValue: 'sentinel',
		preventDefault: function() { this.prevented = true; }
	};
	env.window.listeners.beforeunload[0](event);
	assert.equal(event.prevented, true, '操作在途时离开页面应提示');

	pending.reject({ error: { code: 'internal_error', message: '保存暂不可用' } });
	await waitFor(function() { return !instance.busy; });
	assert.equal(instance.draft !== null, true, '保存失败必须保留草稿');
	assert.equal(instance.listenInput.value, ':9999');
	assert.equal(instance.captureInput.checked, false);
	assert.equal(instance.saveError.title, '保存失败');
	assert.equal(instance.saveOutcome, null);
	assert.equal(instance.busy, false);
	assert.equal(instance.activity, '');
	let text = luciTextOf(root);
	assert.ok(text.indexOf('保存失败') >= 0);
	assert.ok(text.indexOf('保存暂不可用') >= 0);
	assert.equal(text.indexOf('internal_error'), -1, '页面不应显示内部错误码');
	assert.equal(instance.captureInput.disabled, false);
	assert.equal(instance.listenInput.disabled, false);
	assert.equal(instance.usernameInput.disabled, false);
	assert.equal(instance.passwordInput.disabled, false);
	assert.equal(basicButton(root, '保存更改').disabled, false);
	assert.equal(env.notifications.length, 0, '保存失败应在表单反馈区就地显示');

	setBasicField(instance, 'listen', ':9998');
	assert.equal(instance.saveError, null);
	assert.equal(luciTextOf(root).indexOf('保存暂不可用'), -1);
});

await test('LuCI 刷新状态读取最新配置，有草稿时确认丢弃', async function() {
	let current = basicFixture();
	let held = null;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			if (held) {
				const pending = held;
				held = null;
				return pending.promise;
			}
			return { result: { running: true, active: true } };
		},
		get_basic: function() { return { result: current }; }
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	current = basicFixture({
		capture_enabled: false,
		web: { listen: ':10001', username: 'ops', password_set: false },
		web_status: {
			running: true, listen: ':10001', bound_listen: '0.0.0.0:10001',
			last_error: '', restart_required: false
		}
	});
	const pendingRefresh = deferred();
	held = pendingRefresh;
	basicButton(root, '刷新状态').attrs.click();
	await settle(2);
	assert.equal(instance.busy, true);
	assert.equal(instance.activity, 'refresh');
	assert.ok(luciTextOf(root).indexOf('正在刷新状态…') >= 0);
	assert.equal(instance.listenInput, undefined, '刷新中不得显示旧表单');
	assert.equal(env.modals.length, 0, '没有草稿时刷新不应弹确认');
	const leaveEvent = {
		prevented: false,
		returnValue: 'sentinel',
		preventDefault: function() { this.prevented = true; }
	};
	env.window.listeners.beforeunload[0](leaveEvent);
	assert.equal(leaveEvent.prevented, true, '刷新在途时离开页面应提示');
	pendingRefresh.resolve({ result: { running: true, active: true } });
	await waitFor(function() { return !instance.busy && instance.store === current; });
	assert.equal(instance.captureInput.checked, false);
	assert.equal(instance.listenInput.value, ':10001');
	assert.equal(instance.usernameInput.value, 'ops');
	assert.equal(env.reloads.length, 0);
	assert.equal(env.notifications.length, 0, '刷新结果由就地状态表达，不再弹全局通知');
	assert.equal(env.calls.filter(function(call) { return call.method === 'service_status'; }).length, 2);
	assert.equal(env.calls.filter(function(call) { return call.method === 'get_basic'; }).length, 2);

	const callsBeforeDirty = env.calls.length;
	setBasicField(instance, 'username', 'dirty-user');
	assert.equal(instance.isDirty(), true);
	basicButton(root, '刷新状态').attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 1);
	assert.ok(luciTextOf(env.modals[0].content).indexOf('丢弃') >= 0);
	assert.equal(env.calls.length, callsBeforeDirty, '确认前不得发送刷新请求');
	modalButton(env, '取消').attrs.click();
	await settle(2);
	assert.equal(instance.usernameInput.value, 'dirty-user');
	assert.equal(env.calls.length, callsBeforeDirty);
	assert.equal(instance.busy, false);

	basicButton(root, '刷新状态').attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 2);
	modalButton(env, '丢弃修改并刷新').attrs.click();
	await waitFor(function() {
		return !instance.busy && instance.usernameInput && instance.usernameInput.value === 'ops';
	});
	assert.equal(instance.draft, null);
	assert.equal(instance.isDirty(), false);
	assert.equal(instance.store, current);
	assert.equal(env.calls.length, callsBeforeDirty + 2);
	assert.equal(luciTextOf(root).indexOf('正在刷新状态') === -1, true);
});

await test('LuCI 重启服务需确认，有草稿时禁用，完成后重读配置', async function() {
	let running = true;
	let active = true;
	let stopChecks = 0;
	let startedAgain = false;
	const before = basicFixture();
	before.web = { listen: ':9876', username: 'admin', password_set: true };
	before.web_status = {
		running: true,
		listen: ':9998',
		bound_listen: '0.0.0.0:9998',
		last_error: '',
		restart_required: true
	};
	const after = basicFixture();
	const env = createBasicEnv({ respond: {
		get_basic: function() {
			return { result: startedAgain ? after : before };
		},
		service_status: function() {
			if (stopChecks > 0) {
				stopChecks++;
				if (stopChecks >= 3)
					active = false;
			}
			return { result: { running: running, active: active } };
		},
		service_stop: function() {
			running = false;
			active = true;
			stopChecks = 1;
			return { result: { stopping: true } };
		},
		service_start: function() {
			running = true;
			active = true;
			stopChecks = 0;
			startedAgain = true;
			return { result: { started: true } };
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	assert.ok(luciTextOf(root).indexOf('待重启') >= 0);
	assert.ok(instance.serviceRestartButton);
	assert.equal(instance.serviceRestartButton.disabled, false);
	setBasicField(instance, 'listen', ':9999');
	assert.equal(instance.serviceRestartButton.disabled, true);
	assert.ok(luciTextOf(instance.serviceRestartHint).indexOf('请先保存或撤销未保存的修改') >= 0);
	const callsBefore = env.calls.length;
	instance.serviceRestartButton.attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 0, '有未保存修改时不得打开重启确认');
	assert.equal(env.calls.length, callsBefore);
	setBasicField(instance, 'listen', ':9876');
	assert.equal(instance.isDirty(), false);
	assert.equal(instance.serviceRestartButton.disabled, false);
	assert.equal(luciTextOf(instance.serviceRestartHint), '');
	assert.equal(basicButton(root, '保存更改').disabled, true);
	instance.serviceRestartButton.attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 1);
	assert.equal(env.modals[0].title, '重启服务？');
	assert.ok(luciTextOf(env.modals[0].content).indexOf('中断') >= 0);
	assert.equal(env.calls.filter(function(call) { return call.method === 'service_stop'; }).length, 0,
		'确认前不得停止或重启服务');
	modalButton(env, '立即重启').attrs.click();
	await waitFor(function() { return !instance.busy && instance.store === after; }, 8000);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }), [
		'service_status', 'get_basic', 'service_stop', 'service_status',
		'service_status', 'service_start', 'service_status', 'get_basic'
	]);
	assert.equal(instance.serviceRunning, true);
	assert.equal(instance.serviceActive, true);
	assert.equal(instance.busy, false);
	assert.equal(instance.activity, '');
	assert.equal(instance.store.web_status.restart_required, false);
	assert.equal(luciTextOf(root).indexOf('待重启'), -1);
	assert.equal(luciFindAll(root, function(node) {
		return node.tag === 'button' && luciTextOf(node) === '重启服务';
	}).length, 1, '重启完成后应保留运行态重启入口');
	assert.equal(instance.serviceRestartButton.disabled, false);
	assert.equal(instance.serviceBlock.focused, true, '重启完成后键盘焦点应回到服务状态块');
	assert.equal(env.notifications.length, 0, '重启结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 健康运行态常驻重启入口可打开确认并取消', async function() {
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const { instance } = await renderBasic(env);
	assert.equal(instance.store.web_status.restart_required, false);
	assert.ok(instance.serviceRestartButton, '健康运行态必须提供常驻重启入口');
	assert.equal(instance.serviceRestartButton.disabled, false);
	const callsBefore = env.calls.length;
	instance.serviceRestartButton.attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 1);
	assert.equal(env.modals[0].title, '重启服务？');
	const content = luciTextOf(env.modals[0].content);
	assert.ok(content.indexOf('独立 Web') >= 0 && content.indexOf('重新读取配置') >= 0);
	modalButton(env, '取消').attrs.click();
	await settle(2);
	assert.equal(env.calls.length, callsBefore, '取消重启不得触发服务操作');
	assert.equal(instance.busy, false);
	assert.equal(instance.activity, '');
});

await test('LuCI 重启停止阶段报错但已停稳时自动继续启动', async function() {
	let stopped = false;
	let started = false;
	const before = basicFixture();
	const after = basicFixture({ revision: 2 });
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: started ? after : before }; },
		service_status: function() {
			if (started)
				return { result: { running: true, active: true } };
			if (stopped)
				return { result: { running: false, active: false } };
			return { result: { running: true, active: true } };
		},
		service_stop: function() {
			stopped = true;
			return { error: { code: 'service_unavailable', message: '停止响应失败' } };
		},
		service_start: function() {
			started = true;
			return { result: { started: true } };
		}
	} });
	const { instance } = await renderBasic(env);
	await instance.restartService();
	assert.equal(instance.serviceRunning, true);
	assert.equal(instance.serviceError, null);
	assert.equal(instance.store, after);
	assert.equal(instance.busy, false);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }), [
		'service_status', 'get_basic', 'service_stop', 'service_status',
		'service_start', 'service_status', 'get_basic'
	]);
	assert.equal(env.notifications.length, 0, '重启结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 重启启动阶段报错但服务已运行时重读配置', async function() {
	let current = 'running';
	let stopChecks = 0;
	const before = basicFixture();
	const after = basicFixture({ revision: 2 });
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: current === 'restarting' ? after : before }; },
		service_status: function() {
			if (current === 'stopping' && ++stopChecks >= 2)
				current = 'stopped';
			return { result: {
				running: current === 'running' || current === 'restarting',
				active: current !== 'stopped'
			} };
		},
		service_stop: function() {
			current = 'stopping';
			stopChecks = 0;
			return { result: { stopping: true } };
		},
		service_start: function() {
			current = 'restarting';
			return { error: { code: 'service_start_failed', message: '启动响应失败' } };
		}
	} });
	const { instance } = await renderBasic(env);
	await instance.restartService();
	assert.equal(instance.serviceRunning, true);
	assert.equal(instance.serviceError, null);
	assert.equal(instance.store, after);
	assert.equal(instance.busy, false);
	assert.deepEqual(env.calls.map(function(call) { return call.method; }), [
		'service_status', 'get_basic', 'service_stop', 'service_status',
		'service_status', 'service_start', 'service_status', 'get_basic'
	]);
	assert.equal(env.notifications.length, 0, '重启结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 冲突后读取最新配置失败可保留草稿重试', async function() {
	const initial = basicFixture();
	const fresh = {
		revision: 5,
		capture_enabled: false,
		web: { listen: ':10000', username: 'fresh', password_set: false },
		web_status: {
			running: true, listen: ':10000', bound_listen: '0.0.0.0:10000',
			last_error: '', restart_required: false
		}
	};
	let getCalls = 0;
	let applyCalls = 0;
	const env = createBasicEnv({ respond: {
		get_basic: function() {
			getCalls++;
			if (getCalls === 1)
				return { result: initial };
			if (getCalls === 2)
				return { error: { code: 'internal_error', message: '读取最新配置失败' } };
			return { result: fresh };
		},
		apply_basic: function() {
			applyCalls++;
			return { error: { code: 'revision_conflict', message: '配置版本已变化' } };
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	setBasicCapture(instance, false);
	setBasicField(instance, 'listen', ':9999');
	await instance.save();
	assert.equal(applyCalls, 1, '冲突后不应自动重试 apply_basic');
	assert.equal(getCalls, 2);
	assert.equal(instance.busy, false);
	assert.ok(instance.conflict);
	assert.equal(instance.conflict.latestReady, false);
	assert.ok(instance.conflict.error);
	assert.equal(instance.listenInput.value, ':9999');
	assert.equal(instance.captureInput.checked, false);
	assert.equal(instance.usernameInput.value, 'admin');
	assert.equal(instance.saveButton.disabled, true);
	let text = luciTextOf(root);
	assert.ok(text.indexOf('配置版本已变化') >= 0);
	assert.ok(text.indexOf('读取最新配置失败') >= 0);
	assert.equal(text.indexOf('internal_error'), -1);
	assert.ok(basicButton(root, '重试读取最新配置'));
	assert.ok(text.indexOf('最新配置读取失败，请先重试读取') >= 0,
		'读取失败时服务说明应指向可用的重试动作');
	assert.equal(text.indexOf('确认覆盖后再保存'), -1,
		'读取失败时不得提示尚不存在的覆盖动作');
	basicButton(root, '重试读取最新配置').attrs.click();
	await waitFor(function() {
		return !instance.busy && instance.conflict && instance.conflict.latestReady;
	});
	assert.equal(getCalls, 3);
	assert.equal(applyCalls, 1, '重新读取最新配置不得自动保存');
	assert.equal(instance.listenInput.value, ':9999');
	assert.equal(instance.usernameInput.value, 'admin');
	assert.equal(instance.store.revision, 5);
	text = luciTextOf(root);
	assert.ok(text.indexOf('配置版本已变化') >= 0);
	assert.ok(text.indexOf('请重新加载最新配置或确认覆盖后再保存') >= 0);
	assert.ok(basicButton(root, '重新加载最新配置'));
	assert.ok(basicButton(root, '覆盖最新配置并重试'));
	assert.equal(env.calls.some(function(call) {
		return call.method === 'get_config' || call.method === 'apply_config';
	}), false, '基础设置页不得调用旧业务方法');
});

await test('LuCI 覆盖最新配置需再次确认并使用当前草稿与最新版本号', async function() {
	const initial = basicFixture();
	const fresh = {
		revision: 5,
		capture_enabled: false,
		web: { listen: ':10000', username: 'fresh', password_set: false },
		web_status: {
			running: true, listen: ':10000', bound_listen: '0.0.0.0:10000',
			last_error: '', restart_required: false
		}
	};
	let getCalls = 0;
	let applyCalls = 0;
	const applied = [];
	const env = createBasicEnv({ respond: {
		get_basic: function() {
			getCalls++;
			return { result: getCalls === 1 ? initial : fresh };
		},
		apply_basic: function(expected, capture, web) {
			applyCalls++;
			if (applyCalls === 1)
				return { error: { code: 'revision_conflict', message: '配置版本已变化' } };
			applied.push([ expected, capture, web ]);
			return { result: {
				revision: expected + 1,
				capture_enabled: capture,
				web: { listen: web.listen, username: web.username, password_set: fresh.web.password_set },
				web_status: {
					running: true, listen: ':10000', bound_listen: '0.0.0.0:10000',
					last_error: '', restart_required: true
				}
			} };
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	setBasicCapture(instance, false);
	setBasicField(instance, 'listen', ':9999');
	await instance.save();
	assert.equal(applyCalls, 1);
	assert.equal(getCalls, 2);
	assert.ok(instance.conflict && instance.conflict.latestReady);
	setBasicField(instance, 'username', 'ops2');
	assert.equal(instance.saveButton.disabled, true);
	assert.equal(instance.isDirty(), true, '冲突期间仍可编辑草稿');
	basicButton(root, '覆盖最新配置并重试').attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 1);
	assert.ok(luciTextOf(env.modals[0].content).indexOf('覆盖') >= 0);
	assert.equal(applyCalls, 1, '确认前不得覆盖提交');
	modalButton(env, '取消').attrs.click();
	await settle(2);
	assert.equal(applyCalls, 1);
	assert.equal(instance.usernameInput.value, 'ops2');
	assert.equal(instance.listenInput.value, ':9999');
	basicButton(root, '覆盖最新配置并重试').attrs.click();
	await settle(2);
	assert.equal(env.modals.length, 2);
	modalButton(env, '覆盖并重试').attrs.click();
	await waitFor(function() { return applyCalls === 2 && !instance.busy; });
	assert.deepEqual(applied[0], [ 5, false, {
		listen: ':9999', username: 'ops2', password: ''
	} ]);
	assert.equal(getCalls, 2, '覆盖提交不应再次读取配置');
	assert.equal(instance.conflict, null);
	assert.equal(instance.store.revision, 6);
	assert.equal(instance.usernameInput.value, 'ops2');
	assert.equal(instance.listenInput.value, ':9999');
	assert.equal(luciTextOf(root).indexOf('配置版本已变化'), -1);
});

await test('LuCI 未设置密码时提示留空不设置，设置后无需重启', async function() {
	const initial = basicFixture();
	initial.web = { listen: ':9876', username: 'admin', password_set: false };
	let passwordSet = false;
	const applyCalls = [];
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: initial }; },
		apply_basic: function(expected, capture, web) {
			applyCalls.push([ expected, capture, web ]);
			if (web.password !== '')
				passwordSet = true;
			return { result: {
				revision: expected + 1,
				capture_enabled: capture,
				web: { listen: web.listen, username: web.username, password_set: passwordSet },
				web_status: {
					running: true, listen: ':9876', bound_listen: '0.0.0.0:9876',
					last_error: '', restart_required: false
				}
			} };
		}
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	let text = luciTextOf(root);
	assert.ok(text.indexOf('尚未设置管理员密码') >= 0);
	assert.ok(text.indexOf('留空保存不会设置密码') >= 0);
	setBasicCapture(instance, false);
	await instance.save();
	assert.equal(applyCalls.length, 1);
	assert.deepEqual(applyCalls[0], [ 1, false, {
		listen: ':9876', username: 'admin', password: ''
	} ]);
	assert.equal(instance.store.web.password_set, false);
	assert.equal(instance.saveOutcome.needsRestart, false);
	assert.equal(instance.saveOutcome.items.some(function(item) {
		return item.indexOf('独立 Web 管理员凭据') >= 0;
	}), false, '留空密码不得宣称凭据已更新');
	assert.equal(instance.passwordInput.value, '');
	text = luciTextOf(root);
	assert.ok(text.indexOf('尚未设置管理员密码') >= 0);
	assert.ok(text.indexOf('基础设置已保存') >= 0);
	setBasicField(instance, 'password', 'new-password-123');
	await instance.save();
	assert.equal(applyCalls.length, 2);
	assert.deepEqual(applyCalls[1], [ 2, false, {
		listen: ':9876', username: 'admin', password: 'new-password-123'
	} ]);
	assert.equal(instance.store.web.password_set, true);
	assert.equal(instance.saveOutcome.needsRestart, false);
	assert.equal(instance.saveOutcome.items.some(function(item) {
		return item.indexOf('独立 Web 管理员凭据') >= 0;
	}), true);
	assert.equal(instance.passwordInput.value, '', '保存后密码仍不回显');
	text = luciTextOf(root);
	assert.equal(text.indexOf('尚未设置管理员密码'), -1);
	assert.ok(text.indexOf('当前状态：已设置') >= 0);
	assert.ok(text.indexOf('独立 Web 管理员凭据已更新，现有独立 Web 会话已失效。') >= 0);
});

await test('LuCI 启停请求报错但实际已达成目标时按实际状态恢复', async function() {
	let startRequested = false;
	const startEnv = createBasicEnv({ respond: {
		service_status: function() {
			return { result: startRequested
				? { running: true, active: true }
				: { running: false, active: false } };
		},
		service_start: function() {
			startRequested = true;
			return { error: { code: 'service_start_failed', message: '启动响应失败' } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const startRendered = await renderBasic(startEnv);
	await startRendered.instance.startService();
	assert.equal(startRendered.instance.serviceRunning, true);
	assert.equal(startRendered.instance.serviceError, null);
	assert.equal(startRendered.instance.busy, false);
	assert.ok(startRendered.instance.store);
	assert.deepEqual(startEnv.calls.map(function(call) { return call.method; }), [
		'service_status', 'service_start', 'service_status', 'get_basic'
	]);
	assert.equal(startEnv.notifications.length, 0, '启动结果由就地状态表达，不再弹全局通知');

	let stopRequested = false;
	const stopEnv = createBasicEnv({ respond: {
		service_status: function() {
			return { result: stopRequested
				? { running: false, active: false }
				: { running: true, active: true } };
		},
		service_stop: function() {
			stopRequested = true;
			return { error: { code: 'service_unavailable', message: '停止响应失败' } };
		}
	} });
	const stopRendered = await renderBasic(stopEnv);
	await stopRendered.instance.stopService();
	assert.equal(stopRendered.instance.serviceRunning, false);
	assert.equal(stopRendered.instance.serviceActive, false);
	assert.equal(stopRendered.instance.store, null);
	assert.equal(stopRendered.instance.serviceError, null);
	assert.equal(stopRendered.instance.busy, false);
	assert.deepEqual(stopEnv.calls.map(function(call) { return call.method; }), [
		'service_status', 'get_basic', 'service_stop', 'service_status'
	]);
	assert.equal(stopEnv.notifications.length, 0, '停止结果由就地状态表达，不再弹全局通知');
});

await test('LuCI 服务操作后状态无法同步时显示未知并可重试', async function() {
	let failStatus = false;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			if (failStatus)
				return { error: { code: 'service_unavailable', message: '状态不可读' } };
			return { result: { running: false, active: false } };
		},
		service_start: function() {
			failStatus = true;
			return { error: { code: 'service_start_failed', message: '启动响应失败' } };
		}
	} });
	const { instance } = await renderBasic(env);
	await instance.startService();
	assert.equal(instance.serviceKnown, false);
	assert.equal(instance.busy, false);
	assert.equal(instance.serviceError.title, '无法确认服务状态');
	assert.ok(instance.serviceError.message.indexOf('启动响应失败') >= 0);
	assert.ok(instance.serviceError.message.indexOf('状态不可读') >= 0);
	assert.ok(instance.serviceError.message.indexOf('当前服务状态未知') >= 0);
	const text = luciTextOf(instance.root);
	assert.ok(text.indexOf('无法确认服务状态') >= 0);
	assert.equal(text.indexOf('service_unavailable'), -1);
	assert.equal(basicButton(instance.root, '启动服务'), undefined);
	assert.equal(basicButton(instance.root, '停止服务'), undefined);
	assert.ok(basicButton(instance.root, '重试'));
	assert.equal(env.notifications.length, 0, '服务错误应在页内显示');
});

await test('LuCI 基础设置以服务概览和单一配置面板组织信息', async function() {
	const env = createBasicEnv({ respond: { get_basic: function() { return { result: basicFixture() }; } } });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	const overviews = basicByClass(root, 'cp-overview');
	assert.equal(overviews.length, 1, '服务与 Web 状态应合并到一个概览面板');
	const overview = overviews[0];
	const overviewText = luciTextOf(overview);
	assert.ok(overviewText.indexOf('服务状态') >= 0);
	assert.ok(overviewText.indexOf('服务运行中') >= 0);
	assert.ok(overviewText.indexOf('独立 Web 控制台') >= 0, 'Web 状态应与服务状态放在同一概览');
	assert.ok(overviewText.indexOf('打开独立 Web') >= 0);
	assert.equal(luciFindAll(root, function(node) {
		return node.tag === 'h3' && luciTextOf(node) === '服务状态';
	}).length, 1, '不得重复渲染服务状态标签');

	const configs = basicByClass(root, 'cp-config');
	assert.equal(configs.length, 1, '配置应集中在一个面板');
	const config = configs[0];
	const fieldsets = luciFindAll(config, function(node) { return node.tag === 'fieldset'; });
	assert.equal(fieldsets.length, 2);
	assert.deepEqual(fieldsets.map(function(node) {
		const legend = luciFindAll(node, function(child) { return child.tag === 'legend'; })[0];
		return luciTextOf(legend);
	}), [ '全局捕获', '独立 Web 管理员' ]);
	const configText = luciTextOf(config);
	for (const expected of [ '当前状态：已设置', '需重启', '立即生效' ])
		assert.ok(configText.indexOf(expected) >= 0, '配置应直接显示：' + expected);
	for (const field of [ 'capture', 'listen', 'username', 'password' ]) {
		const label = luciFindAll(config, function(node) {
			return node.tag === 'label' && node.attrs && node.attrs.for === 'cp-basic-' + field;
		})[0];
		assert.ok(label, '字段应使用关联标签：' + field);
		assert.ok(luciFindAll(label.children, function(node) {
			return node.tag === 'label';
		}).length === 0);
		const describedBy = String(instance.fieldInputs[field].attrs['aria-describedby'] || '').split(/\s+/);
		assert.ok(describedBy.indexOf('cp-basic-' + field + '-help') >= 0,
			'字段应关联说明文本：' + field);
		assert.ok(luciFindAll(config, function(node) {
			return node.tag === 'p' && node.attrs && node.attrs.id === 'cp-basic-' + field + '-help';
		}).length === 1, '字段说明应可被 aria-describedby 定位：' + field);
		if (field !== 'capture') {
			assert.ok(describedBy.indexOf('cp-basic-' + field + '-error') >= 0,
				'字段应关联错误容器：' + field);
			assert.ok(luciFindAll(config, function(node) {
				return node.attrs && node.attrs.id === 'cp-basic-' + field + '-error' &&
					node.attrs.role === 'alert';
			}).length === 1, '字段错误容器应可被定位并作为警报：' + field);
		}
	}
	const actions = basicByClass(config, 'cp-config-actions')[0];
	assert.ok(actions, '未保存提示与保存操作应在同一操作行');
	assert.ok(luciTextOf(actions).indexOf('没有未保存的修改') >= 0);
	assert.ok(basicButton(actions, '保存更改'));
	assert.ok(basicButton(actions, '撤销修改'));

	const details = luciFindAll(config, function(node) { return node.tag === 'details'; });
	assert.equal(details.length, 1, '长格式说明应折叠按需查看');
	assert.equal(details[0].attrs.open, undefined, '格式说明默认应折叠');
	const detailsText = luciTextOf(details[0]);
	for (const expected of [ '格式为 host:port', '最多 64 字节', '至少 8 个字符', '已缓存 fake 租约' ])
		assert.ok(detailsText.indexOf(expected) >= 0, '折叠说明应保留完整约束：' + expected);
	const summary = luciFindAll(details[0], function(node) { return node.tag === 'summary'; })[0];
	assert.equal(luciTextOf(summary), '格式与限制');

	assert.ok(String(basicButton(root, '停止服务').attrs.class).indexOf('cbi-button-negative') >= 0);
	assert.ok(String(basicButton(root, '保存更改').attrs.class).indexOf('cbi-button-apply') >= 0);
	assert.ok(String(basicButton(root, '刷新状态').attrs.class).indexOf('cbi-button-neutral') >= 0);

	const style = luciFindAll(root, function(node) { return node.tag === 'style'; })[0];
	assert.ok(style, '紧凑与响应式布局需要页面级样式');
	const css = String(style.textContent || '');
	assert.match(css, /\.cp-overview-grid\s*\{/);
	assert.match(css, /grid-template-columns:\s*minmax\(0,\s*1fr\)/);
	assert.match(css, /@media\s*\(max-width:\s*720px\)/);
	assert.match(css, /@media\s*\(max-width:\s*520px\)/);
	assert.match(css, /\.cp-overview-single\s+\.cp-overview-grid\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/,
		'单块概览应铺满整行');
	assert.match(css, /overflow-wrap:\s*anywhere/, '长地址和长错误信息应可换行');
	assert.match(css, /\.cp-service-block:focus-visible\s*\{/, '程序聚焦服务块后应有可见焦点样式');
	assert.equal(basicByClass(root, 'cp-overview-single').length, 0,
		'服务与 Web 双块时保持桌面双列');
});

await test('LuCI 保存结果在配置面板就地反馈且不重复全局通知', async function() {
	const old = basicFixture();
	const env = createBasicEnv({ respond: {
		get_basic: function() { return { result: old }; },
		apply_basic: function(expected, capture, web) {
			return { result: {
				revision: expected + 1,
				capture_enabled: capture,
				web: { listen: web.listen, username: web.username, password_set: old.web.password_set },
				web_status: {
					running: true,
					listen: old.web.listen,
					bound_listen: old.web_status.bound_listen,
					last_error: '',
					restart_required: true
				}
			} };
		}
	} });
	const { instance } = await renderBasic(env);
	setBasicField(instance, 'listen', '0.0.0.0:9999');
	await instance.save();
	assert.equal(env.notifications.length, 0, '保存成功不再以全局提示条重复通知');
	const config = basicByClass(instance.root, 'cp-config')[0];
	const feedback = instance.saveFeedbackNode;
	assert.ok(config, '保存后配置面板应保留');
	assert.ok(luciFindAll(config, function(node) { return node === feedback; }).length === 1,
		'保存反馈应位于配置面板内');
	assert.ok(luciTextOf(feedback).indexOf('基础设置已保存') >= 0);
	assert.ok(luciTextOf(feedback).indexOf('需要重启') >= 0);
	const shortcut = basicButton(feedback, '重启服务');
	assert.ok(shortcut, '待重启反馈应提供快捷重启');
	assert.ok(String(shortcut.attrs.class).indexOf('cbi-button-apply') >= 0);
	const actions = basicByClass(config, 'cp-config-actions')[0];
	assert.equal(config.children.indexOf(feedback) + 1, config.children.indexOf(actions),
		'反馈应紧邻配置操作行上方');
	assert.equal(feedback.focused, true, '保存反馈获得焦点，避免重绘后焦点落到页头');
	assert.ok(luciTextOf(instance.root).indexOf('待重启') >= 0);
});

await test('LuCI 服务操作中保留结构占位且不展示旧配置值', async function() {
	let held = null;
	let statusCalls = 0;
	const env = createBasicEnv({ respond: {
		service_status: function() {
			statusCalls++;
			if (held) {
				const pending = held;
				held = null;
				return pending.promise;
			}
			return { result: { running: true, active: true } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const { instance } = await renderBasic(env);
	const root = instance.root;
	const pending = deferred();
	held = pending;
	basicButton(root, '刷新状态').attrs.click();
	await settle(2);
	assert.equal(instance.busy, true);
	assert.equal(statusCalls, 2);
	assert.ok(luciTextOf(root).indexOf('更新中') >= 0, 'Web 块应明确标示状态更新中');
	const placeholders = basicByClass(root, 'cp-config-placeholder');
	assert.equal(placeholders.length, 1, '配置区应保留占位，避免布局骤降');
	assert.equal(instance.listenInput, undefined, '操作期间不得显示旧配置表单');
	assert.equal(luciTextOf(root).indexOf('http://192.168.1.1:9876/'), -1, '操作期间不得继续展示旧入口');
	pending.resolve({ result: { running: true, active: true } });
	await waitFor(function() { return !instance.busy && !!instance.listenInput; });
	assert.equal(basicByClass(root, 'cp-config-placeholder').length, 0);
	assert.equal(instance.listenInput.value, ':9876');
	assert.equal(env.notifications.length, 0, '刷新结果由就地状态表达，不再弹全局通知');

	let readCalls = 0;
	let refreshHeld = null;
	const downEnv = createBasicEnv({ respond: {
		service_status: function() {
			if (refreshHeld) {
				const pending = refreshHeld;
				refreshHeld = null;
				return pending.promise;
			}
			return { result: { running: true, active: true } };
		},
		get_basic: function() {
			readCalls++;
			if (readCalls === 1)
				return { error: { code: 'internal_error', message: '配置读取失败' } };
			return { result: basicFixture() };
		}
	} });
	const down = (await renderBasic(downEnv)).instance;
	assert.ok(down.configError, '读取失败应保留错误态');
	assert.equal(down.listenInput, undefined);
	const refreshPending = deferred();
	refreshHeld = refreshPending;
	basicButton(down.root, '刷新状态').attrs.click();
	await settle(2);
	assert.equal(down.busy, true);
	assert.equal(basicByClass(down.root, 'cp-config-placeholder').length, 1,
		'配置读取失败后进入刷新仍应显示配置占位');
	assert.equal(down.listenInput, undefined);
	refreshPending.resolve({ result: { running: true, active: true } });
	await waitFor(function() { return !down.busy && !!down.listenInput; });
	assert.equal(down.listenInput.value, ':9876');
});

await test('LuCI 保存中和冲突中禁用重启且忙碌提示优先于草稿', async function() {
	const old = basicFixture();
	let getCalls = 0;
	const conflictRead = deferred();
	const saveResponse = deferred();
	const env = createBasicEnv({ respond: {
		get_basic: function() {
			getCalls++;
			if (getCalls === 1)
				return { result: old };
			return conflictRead.promise;
		},
		apply_basic: function() { return saveResponse.promise; }
	} });
	const { instance } = await renderBasic(env);
	setBasicField(instance, 'listen', ':9999');
	assert.equal(instance.serviceRestartButton.disabled, true);
	basicButton(instance.root, '保存更改').attrs.click();
	await settle(2);
	assert.equal(instance.busy, true);
	assert.equal(instance.serviceRestartButton.disabled, true);
	assert.ok(luciTextOf(instance.serviceRestartHint).indexOf('操作进行中') >= 0,
		'保存进行中应优先显示忙碌，而不是草稿提示');
	assert.equal(luciTextOf(instance.serviceRestartHint).indexOf('请先保存或撤销'), -1);
	assert.ok(luciTextOf(instance.saveFeedbackNode).indexOf('正在保存') >= 0);
	assert.equal(instance.saveFeedbackNode.focused, true);
	const saveBadge = luciFindAll(instance.root, function(node) {
		return node.attrs && String(node.attrs.class || '').indexOf('cp-status-badge') >= 0;
	})[0];
	assert.ok(String(saveBadge.attrs.class).indexOf('cp-status-success') >= 0,
		'保存中服务色点仍应表示运行中，而不是操作中');
	assert.ok(luciTextOf(instance.root).indexOf('默认不随系统启动') >= 0,
		'保存中不得隐藏默认不自启脚注，避免高度跳动');
	assert.ok(luciTextOf(instance.root).indexOf('正在保存基础设置并读取最新状态。') >= 0);
	assert.equal(luciTextOf(instance.root).indexOf('可修改配置，或停止、重启服务。'), -1,
		'保存中不得显示可修改配置');

	saveResponse.reject({ error: { code: 'revision_conflict', message: '配置版本已变化' } });
	await settle(3);
	assert.equal(instance.activity, 'conflict');
	assert.equal(instance.busy, true);
	assert.ok(luciTextOf(instance.serviceRestartHint).indexOf('操作进行中') >= 0,
		'冲突后读取最新配置期间仍属于忙碌状态');
	assert.ok(luciTextOf(instance.root).indexOf('配置版本已变化，正在读取最新配置。') >= 0);
	assert.ok(luciTextOf(instance.root).indexOf('默认不随系统启动') >= 0);
	conflictRead.resolve({ result: basicFixture({
		revision: 5,
		web: { listen: ':10000', username: 'fresh', password_set: true }
	}) });
	await waitFor(function() { return !instance.busy && instance.conflict && instance.conflict.latestReady; });
	assert.equal(instance.listenInput.value, ':9999', '冲突后草稿必须保留');
	assert.equal(instance.serviceRestartButton.disabled, true);
	const hint = luciTextOf(instance.serviceRestartHint);
	assert.ok(hint.indexOf('请先重新加载最新配置或确认覆盖') >= 0, '冲突提示优先于草稿提示');
	assert.equal(hint.indexOf('请先保存或撤销'), -1);
	assert.ok(luciTextOf(instance.root).indexOf('基础设置存在版本冲突') >= 0,
		'冲突读取完成后服务说明应提示版本冲突');
	assert.equal(instance.saveFeedbackNode.focused, true, '冲突反馈应获得焦点');
	const modalsBefore = env.modals.length;
	instance.serviceRestartButton.attrs.click();
	await settle(2);
	assert.equal(env.modals.length, modalsBefore, '冲突期间重启方法入口也不得打开确认框');
});

await test('LuCI 等待轮询在延时跨过截止时间后不再发起第二次请求', async function() {
	const pollMs = Number((read(BASIC).match(/var SERVICE_READY_POLL_MS = (\d+);/) || [])[1]);
	assert.ok(Number.isFinite(pollMs) && pollMs > 0, '应能读取轮询间隔常量');
	const callCounts = { service: 0, basic: 0, stop: 0 };
	const downEnv = createBasicEnv({ respond: {
		service_status: function() {
			callCounts.service++;
			return { result: { running: false, active: false } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const down = (await renderBasic(downEnv)).instance;
	let failBasic = false;
	const basicEnv = createBasicEnv({ respond: {
		get_basic: function() {
			callCounts.basic++;
			return failBasic
				? { error: { code: 'internal_error', message: '配置仍不可读' } }
				: { result: basicFixture() };
		}
	} });
	const basicInstance = (await renderBasic(basicEnv)).instance;
	const upEnv = createBasicEnv({ respond: {
		service_status: function() {
			callCounts.stop++;
			return { result: { running: true, active: true } };
		},
		get_basic: function() { return { result: basicFixture() }; }
	} });
	const up = (await renderBasic(upEnv)).instance;
	const readNow = Date.now;
	const readSetTimeout = globalThis.setTimeout;
	try {
		let fakeNow = 1000000;
		Date.now = function() { return fakeNow; };
		globalThis.setTimeout = function(callback, ms) {
			fakeNow += Number(ms) || 0;
			return readSetTimeout(callback, 0);
		};
		const deadline = function() { return fakeNow + Math.floor(pollMs / 2); };
		const beforeService = callCounts.service;
		await assert.rejects(down.waitForService(10, deadline()), /等待服务就绪超时/);
		assert.equal(callCounts.service, beforeService + 1, '延时后越界不得继续请求服务状态');

		const beforeBasic = callCounts.basic;
		failBasic = true;
		await assert.rejects(basicInstance.waitForBasic(10, deadline()), /配置仍不可读/);
		assert.equal(callCounts.basic, beforeBasic + 1, '延时后越界不得继续读取基础设置');

		const beforeStop = callCounts.stop;
		await assert.rejects(up.waitForServiceStop(10, deadline()), /等待服务停止超时/);
		assert.equal(callCounts.stop, beforeStop + 1, '延时后越界不得继续请求停止状态');
	} finally {
		Date.now = readNow;
		globalThis.setTimeout = readSetTimeout;
	}
});

await test('文档：扫码证书下载与 MCP 接入教程覆盖操作步骤和安全边界', function() {
	const setup = read('docs/mcp-client-setup.md');
	const readme = read('README.md');
	const api = read('docs/management-api.md');
	const design = read('docs/standalone-web-design.md');
	const flowDoc = read('docs/flow-analysis.md');

	assert.ok(setup.indexOf('Streamable HTTP') >= 0 && setup.indexOf('POST /mcp') >= 0);
	assert.ok(setup.indexOf('claude mcp add --transport http capture-proxy') >= 0);
	assert.ok(setup.indexOf('"mcpServers"') >= 0);
	assert.ok(setup.indexOf('DSH 连接器（Connectors）') >= 0);
	assert.ok(setup.indexOf('<MCP 令牌>') >= 0);
	assert.ok(setup.indexOf('重启 manager') >= 0 && setup.indexOf('防火墙') >= 0);
	assert.ok(setup.indexOf('/etc/init.d/capture-proxy restart') >= 0);
	assert.ok(setup.indexOf('MCP 已停用') >= 0 && setup.indexOf('尚未通过重启生效') >= 0,
		'401 排错应覆盖停用和未重启');
	assert.ok(setup.indexOf('启用状态下不能清空令牌') >= 0);
	assert.ok(setup.indexOf('OpenWrt 默认 LAN 区域通常已放行') >= 0);
	assert.ok(setup.indexOf('实验性插件') >= 0);
	assert.ok(setup.indexOf('401') >= 0 && setup.indexOf('404') >= 0 &&
		setup.indexOf('405') >= 0 && setup.indexOf('连接被拒绝') >= 0);
	assert.ok(setup.indexOf('HTTP 明文') >= 0 && setup.indexOf('令牌轮换') >= 0 &&
		setup.indexOf('按设备、域名或用户分权') >= 0);
	assert.ok(readme.indexOf('docs/mcp-client-setup.md') >= 0);
	assert.ok(readme.indexOf('POST /api/certificate/qr') >= 0 &&
		readme.indexOf('扫码下载') >= 0);
	assert.ok(readme.indexOf('安装不会启动服务') >= 0 && readme.indexOf('重启后保持关闭') >= 0,
		'README 应说明服务默认关闭与重启后关闭');
	assert.ok(readme.indexOf('六个只读工具') >= 0, 'README 应列出六个 MCP 工具');
	assert.ok(readme.indexOf('service_status') >= 0 && readme.indexOf('service_start') >= 0,
		'README 应说明 LuCI 服务启停能力');
	assert.ok(readme.indexOf('点击“启动服务”') >= 0 && readme.indexOf('确认“重启服务”') >= 0,
		'README 应描述显式启动与重启流程');
	assert.ok(readme.indexOf('不再以全局通知重复提示成功') >= 0,
		'README 应说明保存反馈不再使用全局通知');
	assert.equal(readme.indexOf('“运行服务”开关'), -1, 'README 不应保留旧开关描述');
	assert.ok(setup.indexOf('六个只读工具') >= 0 && setup.indexOf('diagnose') >= 0,
		'MCP 教程应列出分析工具并说明先启动服务');
	assert.ok(setup.indexOf('点击“启动服务”') >= 0 && setup.indexOf('确认“重启服务”') >= 0,
		'MCP 教程应描述显式启动与重启流程');
	assert.equal(setup.indexOf('“运行服务”开关'), -1, 'MCP 教程不应保留旧开关描述');
	assert.ok(api.indexOf('GET /api/certificate/<token>') >= 0 &&
		api.indexOf('不包含证书正文') >= 0);
	assert.ok(api.indexOf('服务状态与启停') >= 0 && api.indexOf('### 4.3 分析工具') >= 0);
	assert.ok(api.indexOf('重启服务') >= 0, '管理接口文档应说明页面重启由停止和启动组成');
	assert.ok(api.indexOf('确认再重启') >= 0 || api.indexOf('先确认再重启') >= 0,
		'管理接口文档应说明重启前确认');
	assert.ok(design.indexOf('WEB-16') >= 0 && design.indexOf('WEB-17') >= 0 &&
		design.indexOf('WEB-18') >= 0 && design.indexOf('WEB-19') >= 0 &&
		design.indexOf('WEB-20') >= 0 && design.indexOf('WEB-21') >= 0 &&
		design.indexOf('WEB-22') >= 0 && design.indexOf('WEB-23') >= 0 &&
		design.indexOf('WEB-24') >= 0 && design.indexOf('WEB-25') >= 0 &&
		design.indexOf('WEB-26') >= 0,
		'设计文档应包含基础设置完整交互与响应式场景');
	assert.ok(flowDoc.indexOf('FLOW-11') >= 0 && flowDoc.indexOf('除最左侧对比勾选列外') >= 0,
		'Flows 文档应说明记录表列与检查器验收场景');
	assert.ok(design.indexOf('除最左侧对比勾选列外') >= 0 && readme.indexOf('除最左侧对比勾选列外') >= 0,
		'设计文档与 README 应与记录表列定义一致');
assert.ok(flowDoc.indexOf('自动刷新保留当前详情') >= 0 && design.indexOf('自动刷新保留当前详情') >= 0,
	'文档应说明自动刷新保留当前详情与手动移除关闭的边界');
});

function connectionFlow(id, connectionId, scope) {
	return {
		...makeLightFlow(id),
		connection_id: connectionId,
		scope: scope || 'request'
	};
}

async function connectionViewPage(flows, detailFlows) {
	const listed = flows.map(function(flow) {
		return makeLightFlow(flow.id);
	}).map(function(light, index) {
		const source = flows[index];
		return { ...light, ...source };
	});
	const env = createViewEnv({
		view: 'flows',
		respond: rpcRespond({
			status: function() { return { result: { revision: 1 } }; },
			get_config: function() { return { result: { revision: 1, config: { devices: [], upstreams: [] } } }; },
			list_flows: function() { return { result: { flows: listed } }; },
			get_flow: function(params) {
				const flow = detailFlows.find(item => item.id === params.id);
				return flow ? { result: { flow } } : { error: { code: 'not_found', message: 'flow 不存在' } };
			},
			get_flow_content: function() { return { result: { protocol_content: [], protocol_content_truncated: false } }; }
		})
	});
	const view = makeView(env, 'flows');
	const data = await view.load();
	const root = view.render(data);
	env.document.body.appendChild(root);
	return { env, view, root };
}

await test('连接视图：同一连接多条请求只展示一行并保留请求上下文', async function() {
	const newer = connectionFlow('req-new', 'conn-group', 'request');
	newer.path = '/new';
	const older = connectionFlow('req-old', 'conn-group', 'request');
	older.path = '/old';
	const other = connectionFlow('req-other', 'conn-other', 'request');
	const { root } = await connectionViewPage([ newer, older, other ], [ newer, older, other ]);
	const rows = root.querySelectorAll('.cp-flow-row');
	assert.equal(rows.length, 2, '同一连接的两条请求应合并为一行');
	const group = root.querySelector('.cp-flow-row[data-connection-id="conn-group"]');
	assert.ok(group, '应保留连接行标识');
	assert.match(textOf(group), /本页 2 个请求/);
	assert.equal(group.getAttribute('data-flow-id'), 'req-new');
	assert.equal(root.querySelector('[data-flow-id="req-old"]'), null, '同连接请求不应再生成独立行');
});

await test('连接视图：按时间顺序展示阶段、错误与同一连接请求', async function() {
	const flow = connectionFlow('req-main', 'conn-timeline', 'request');
	flow.error = '上游连接失败';
	flow.path = '/timeline';
	flow.connection = {
		id: 'conn-timeline',
		status: 'failed',
		phases: [
			{ id: 'p2', sequence: 2, scope: 'connection', kind: 'classify', status: 'success', duration_ms: 2 },
			{ id: 'p1', sequence: 1, scope: 'connection', kind: 'accept', status: 'success', duration_ms: 1 },
			{ id: 'p3', sequence: 3, scope: 'connection', kind: 'connect', status: 'failed', duration_ms: 20, error: 'connection refused', upstream: 'direct' },
			{ id: 'p4', sequence: 4, scope: 'connection', kind: 'close', status: 'closed', duration_ms: 1 }
		],
		requests: [
			{ id: 'req-main', method: 'GET', host: 'example.com', path: '/timeline', status: 502 },
			{ id: 'req-sibling', method: 'GET', host: 'example.com', path: '/other', status: 200 }
		]
	};
	const sibling = connectionFlow('req-sibling', 'conn-timeline', 'request');
	sibling.path = '/other';
	const { view, root } = await connectionViewPage([ flow, sibling ], [ flow, sibling ]);
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.equal(view.detailHost.querySelectorAll('.cp-phase-item').length, 4);
	const order = Array.from(view.detailHost.querySelectorAll('.cp-phase-sequence')).map(node => textOf(node));
	assert.deepEqual(order, [ '#1', '#2', '#3', '#4' ], '阶段应严格按序号展示');
	const timeline = textOf(view.detailHost.querySelector('.cp-phase-timeline'));
	assert.match(timeline, /首包分类/);
	assert.match(timeline, /上游建立连接/);
	assert.match(timeline, /connection refused/);
	assert.match(textOf(view.detailHost.querySelector('.cp-connection-requests')), /req-sibling|GET example\.com\/other/);
});

await test('连接视图：无请求的连接失败也能在同一列表和详情中展示', async function() {
	const flow = connectionFlow('conn-failed', 'conn-failed', 'connection');
	flow.host = '';
	flow.path = '';
	flow.method = '';
	flow.status = 0;
	flow.error = '首部解析失败';
	flow.connection = {
		id: 'conn-failed',
		status: 'failed',
		phases: [
			{ id: 'p1', sequence: 1, scope: 'connection', kind: 'accept', status: 'success', duration_ms: 1 },
			{ id: 'p2', sequence: 2, scope: 'connection', kind: 'classify', status: 'failed', duration_ms: 3, error: '首部解析失败' },
			{ id: 'p3', sequence: 3, scope: 'connection', kind: 'close', status: 'closed', duration_ms: 1 }
		],
		requests: []
	};
	const { view, root } = await connectionViewPage([ flow ], [ flow ]);
	assert.equal(root.querySelectorAll('.cp-flow-row').length, 1);
	assert.match(textOf(root.querySelector('.cp-flow-row')), /无请求/);
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.match(textOf(view.detailHost), /连接错误/);
	assert.match(textOf(view.detailHost.querySelector('.cp-phase-timeline')), /首包分类/);
	assert.match(textOf(view.detailHost.querySelector('.cp-connection-requests')), /没有形成完整的 HTTP 请求/);
});

await test('连接视图：活跃连接、总数与截断摘要都有明确提示', async function() {
	const flow = connectionFlow('req-live', 'conn-live', 'request');
	flow.path = '/live';
	flow.connection = {
		id: 'conn-live',
		phases: [
			{ id: 'p101', sequence: 101, scope: 'connection', kind: 'accept', status: 'success', duration_ms: 1 }
		],
		phase_count: 101,
		phases_truncated: true,
		requests: [
			{ id: 'req-live', method: 'GET', host: 'example.com', path: '/live', status: 200 }
		],
		request_count: 75,
		requests_truncated: true
	};
	const { view, root } = await connectionViewPage([ flow ], [ flow ]);
	click(findDetailButtons(root)[0]);
	await settle(3);
	const text = textOf(view.detailHost);
	assert.match(text, /进行中/, '未结束连接应显示进行中而不是未知');
	assert.match(text, /仅显示最近的 1 项（共 101 项）/);
	assert.match(text, /仅显示最近的 1 条（共 75 条）/);
	const basic = textOf(view.detailHost.querySelector('.cp-detail-kv'));
	assert.match(basic, /连接阶段101/);
	assert.match(basic, /连接请求75/);
});

await test('连接视图：摘要全部因展示上限省略时不误报无请求或无阶段', async function() {
	const flow = connectionFlow('req-hidden', 'conn-hidden', 'request');
	flow.connection = {
		id: 'conn-hidden',
		phases: [],
		phase_count: 80,
		phases_truncated: true,
		requests: [],
		request_count: 60,
		requests_truncated: true
	};
	const { view, root } = await connectionViewPage([ flow ], [ flow ]);
	click(findDetailButtons(root)[0]);
	await settle(3);
	const text = textOf(view.detailHost);
	assert.match(text, /阶段超过详情展示上限（共 80 项）/);
	assert.match(text, /请求摘要超过详情展示上限（共 60 条）/);
	assert.ok(!text.includes('该连接没有形成完整的 HTTP 请求'), '截断省略请求时不应误报无请求');
	assert.ok(!text.includes('尚未记录到阶段'), '截断省略阶段时不应误报无阶段');
});

await test('连接视图：点击同连接请求切换详情并在重绘和关闭后保持行标记与焦点', async function() {
	const main = connectionFlow('req-main', 'conn-switch', 'request');
	main.path = '/main';
	const sibling = connectionFlow('req-sibling', 'conn-switch', 'request');
	sibling.path = '/sibling';
	const connection = {
		id: 'conn-switch',
		status: 'closed',
		phases: [
			{ id: 'p1', sequence: 1, scope: 'connection', kind: 'accept', status: 'success', duration_ms: 1 },
			{ id: 'p2', sequence: 2, scope: 'connection', kind: 'close', status: 'closed', duration_ms: 1 }
		],
		requests: [
			{ id: 'req-main', method: 'GET', host: 'example.com', path: '/main', status: 200 },
			{ id: 'req-sibling', method: 'GET', host: 'example.com', path: '/sibling', status: 200 }
		]
	};
	main.connection = connection;
	sibling.connection = connection;
	const { env, root, view } = await connectionViewPage([ main, sibling ], [ main, sibling ]);
	click(findDetailButtons(root)[0]);
	await settle(3);
	assert.equal(view.detail?.id, 'req-main');
	const link = findElement(view.detailHost, function(el) {
		return el.localName === 'button' && textOf(el).indexOf('/sibling') >= 0;
	});
	assert.ok(link, '连接请求列表应提供可点击的其他请求');
	click(link);
	await settle(3);
	assert.equal(view.detail?.id, 'req-sibling', '点击后应切换到同一连接的另一个请求');
	assert.equal(rpcCalls(env, 'get_flow').length, 2, '切换请求应读取目标请求详情');
	assert.match(textOf(view.detailHost.querySelector('.cp-inspector-request')), /\/sibling/);
	let row = root.querySelector('.cp-flow-row[data-connection-id="conn-switch"]');
	assert.ok(row.classList.contains('cp-flow-row-active'), '非主请求详情仍应高亮所属连接行');
	assert.equal(row.getAttribute('aria-current'), 'true');
	assert.ok(view.detailHost.querySelector('.cp-connection-request-active')?.textContent.includes('/sibling'));
	const oldTrigger = row.querySelector('.cp-flow-detail');
	oldTrigger.focus();
	view.drawRecords(true);
	await settle();
	row = root.querySelector('.cp-flow-row[data-connection-id="conn-switch"]');
	assert.ok(row.classList.contains('cp-flow-row-active'), '重绘后仍应高亮所属连接行');
	assert.equal(row.getAttribute('aria-current'), 'true');
	assert.equal(env.document.activeElement, row.querySelector('.cp-flow-detail'), '重绘后焦点应回到连接行触发按钮');
	click(view.closeButton);
	await settle();
	assert.equal(view.detail, null);
	row = root.querySelector('.cp-flow-row[data-connection-id="conn-switch"]');
	assert.equal(env.document.activeElement, row.querySelector('.cp-flow-detail'), '关闭后焦点应回到所属连接行触发按钮');
});

if (failed) {
	console.error('失败：' + failed + ' 组，通过：' + passed + ' 组');
	process.exitCode = 1;
} else {
	console.log('\n全部通过：' + passed + ' 组检查');
}
