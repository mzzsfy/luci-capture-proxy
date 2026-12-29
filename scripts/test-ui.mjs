// 纯 Node 静态检查 + common.js 逻辑测试（不依赖 LuCI/OpenWrt 运行时）。
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';

const ROOT = process.cwd();
const RPCD = 'root/usr/libexec/rpcd/luci-capture-proxy';
const ACL = 'root/usr/share/rpcd/acl.d/luci-capture-proxy.json';
const MENU = 'root/usr/share/luci/menu.d/luci-capture-proxy.json';
const INIT = 'root/etc/init.d/capture-proxy';
const VIEW_DIR = 'root/www/luci-static/resources/view/capture-proxy';

let passed = 0;
function ok(name) {
	passed++;
	console.log('ok - ' + name);
}

function read(file) {
	return fs.readFileSync(path.join(ROOT, file), 'utf8');
}

// ---------- E / ui 模拟 ----------
function E(tag, attrs, children) {
	return {
		tag: tag,
		attrs: attrs || {},
		children: children === undefined ? [] : (Array.isArray(children) ? children : [ children ])
	};
}

function walk(node, cb) {
	if (node === null || node === undefined)
		return;
	if (Array.isArray(node)) {
		node.forEach(function(item) { walk(item, cb); });
		return;
	}
	if (typeof(node) === 'object') {
		if (node.tag)
			cb(node);
		walk(node.children, cb);
	}
}

function textOf(node) {
	if (node === null || node === undefined)
		return '';
	if (typeof(node) === 'string')
		return node;
	if (Array.isArray(node))
		return node.map(textOf).join('');
	if (typeof(node) === 'object')
		return textOf(node.children);
	return String(node);
}

function classList(node) {
	return String((node && node.attrs && node.attrs.class) || '').split(/\s+/).filter(Boolean);
}

function hasClass(node, name) {
	return classList(node).indexOf(name) >= 0;
}

function walkWithAncestors(node, ancestors, cb) {
	if (Array.isArray(node)) {
		node.forEach(function(item) { walkWithAncestors(item, ancestors, cb); });
		return;
	}
	if (!node || typeof(node) !== 'object')
		return;
	if (node.tag) {
		cb(node, ancestors);
		walkWithAncestors(node.children, ancestors.concat([ node ]), cb);
	}
}

function findRowByText(nodes, needle) {
	let found = null;
	walk(nodes, function(node) {
		if (!found && node.tag === 'tr' && textOf(node).indexOf(needle) >= 0)
			found = node;
	});
	return found;
}

function makeUI(mode, notificationSignature) {
	const state = { notifications: [], modals: [], dialogs: [], hideCount: 0 };

	function recordNotification(title, content, timeout, classes) {
		state.notifications.push({
			title: title,
			text: textOf(content),
			timeout: timeout,
			classes: classes,
			type: classes[classes.length - 1]
		});
	}

	function findButton(nodes, predicate) {
		let found = null;
		walk(nodes, function(node) {
			if (!found && node.tag === 'button' && predicate(node))
				found = node;
		});
		return found;
	}

	const ui = {
		showModal(title, children) {
			state.modals.push(title);
			state.dialogs.push({ title: title, children: children });
			if (mode === 'confirm') {
				const button = findButton(children, function(node) {
					return typeof(node.attrs.click) === 'function' && String(node.attrs.class || '').indexOf('cbi-button-negative') >= 0;
				});
				if (button)
					button.attrs.click();
			} else if (mode === 'cancel') {
				const button = findButton(children, function(node) {
					return typeof(node.attrs.click) === 'function' &&
						String(node.attrs.class || '') === 'btn' && textOf(node) === '取消';
				});
				if (button)
					button.attrs.click();
			}
		},
		hideModal() { state.hideCount++; }
	};

	if (notificationSignature === 'modern') {
		ui.addNotification = function(title, content, ...classes) {
			recordNotification(title, content, null, classes);
		};
	} else {
		ui.addNotification = function(title, content, timeout, ...classes) {
			recordNotification(title, content, timeout, classes);
		};
	}

	return { ui, state };
}

function loadCommon(handler, uiMode, notificationSignature) {
	const calls = [];
	const uiPack = makeUI(uiMode || 'none', notificationSignature || 'legacy');

	function BaseClass() {}
	BaseClass.extend = function(properties) {
		function Cls() {}
		Cls.prototype = Object.create(BaseClass.prototype);
		Object.assign(Cls.prototype, properties);
		Cls.prototype.constructor = Cls;
		return Cls;
	};

	const rpc = {
		declare(options) {
			return function() {
				const args = Array.prototype.slice.call(arguments);
				const params = {};
				(options.params || []).forEach(function(name, index) {
					if (args[index] !== undefined)
						params[name] = args[index];
				});
				calls.push({ method: options.method, params: params, options: options });
				return Promise.resolve().then(function() {
					return handler(options.method, params);
				});
			};
		}
	};

	const source = read(path.join(VIEW_DIR, 'common.js'));
	const factory = new Function('baseclass', 'rpc', 'ui', 'E', source);
	const CommonClass = factory(BaseClass, rpc, uiPack.ui, E);
	assert.equal(typeof CommonClass, 'function', 'common.js 必须返回 baseclass 子类（LuCI 会 new 它）');
	const mod = new CommonClass();
	return { mod: mod, calls: calls, ui: uiPack.ui, uiState: uiPack.state };
}

function makeViewBase() {
	function View() {}
	View.extend = function(properties) {
		function Cls() {}
		Cls.prototype = Object.create(View.prototype);
		Object.assign(Cls.prototype, properties);
		Cls.prototype.constructor = Cls;
		return Cls;
	};
	return View;
}

function loadView(page, handler, uiMode, notificationSignature) {
	const loaded = loadCommon(handler, uiMode, notificationSignature);
	const dom = {
		content(root, children) {
			root.content = children;
		}
	};
	const source = read(path.join(VIEW_DIR, page + '.js'));
	const factory = new Function('view', 'ui', 'dom', 'common', 'E', source);
	const View = factory(makeViewBase(), loaded.ui, dom, loaded.mod, E);
	const instance = new View();
	return { view: instance, common: loaded.mod, calls: loaded.calls, uiState: loaded.uiState };
}

function loadFlowsView(handler) {
	const loaded = loadCommon(handler, 'none');
	const dom = {
		content(root, children) {
			root.content = children;
		}
	};
	const source = read(path.join(VIEW_DIR, 'flows.js'));
	const factory = new Function('view', 'ui', 'dom', 'common', 'E', source);
	const FlowsView = factory(makeViewBase(), loaded.ui, dom, loaded.mod, E);
	const instance = new FlowsView();
	instance.store = { status: {}, config: { devices: [], upstreams: [] }, revision: 1 };
	instance.state = {
		filters: { device_mac: '', host: '', upstream: '', since: '', until: '', limit: 20 },
		offset: 0,
		flows: [],
		lastCount: 0
	};
	return { view: instance, common: loaded.mod, calls: loaded.calls, uiState: loaded.uiState };
}

function findDetailButtons(nodes) {
	const buttons = [];
	walk(nodes, function(node) {
		if (node.tag === 'button' && textOf(node) === '详情')
			buttons.push(node);
	});
	return buttons;
}

function flushTasks() {
	return new Promise(function(resolve) { setTimeout(resolve, 0); });
}

function envelopeError(code, message, details) {
	const error = { code: code, message: message };
	if (details !== undefined)
		error.details = details;
	return { error: error };
}

// ---------- 静态检查 ----------
const shChecks = execFileSync('sh', [ '-n', RPCD ], { cwd: ROOT, encoding: 'utf8' });
assert.equal(shChecks, '');
ok('sh -n rpcd 脚本');

execFileSync('sh', [ '-n', INIT ], { cwd: ROOT, encoding: 'utf8' });
ok('sh -n init.d 脚本');

const listRaw = execFileSync('sh', [ RPCD, 'list' ], { cwd: ROOT, encoding: 'utf8' });
const rpcdList = JSON.parse(listRaw);
const rpcdMethods = Object.keys(rpcdList).sort();
assert.deepEqual(rpcdMethods, [
	'apply_config', 'ca_cert', 'clear_flows', 'diagnose', 'get_config', 'get_flow',
	'get_flow_content', 'list_clients', 'list_flows', 'status', 'test_upstream'
].sort());
ok('rpcd list 输出合法且方法完整');
assert.deepEqual(Object.keys(rpcdList.get_flow), [ 'id' ]);
ok('rpcd get_flow 参数 schema');
assert.deepEqual(Object.keys(rpcdList.get_flow_content), [ 'id' ]);
ok('rpcd get_flow_content 参数 schema');

const unknownRaw = execFileSync('sh', [ RPCD, 'call', 'not_a_method' ], { cwd: ROOT, encoding: 'utf8' });
assert.equal(JSON.parse(unknownRaw).error.code, 'method_not_found');
ok('rpcd call 白名单拒绝未知方法');

const acl = JSON.parse(read(ACL))['luci-capture-proxy'];
const aclRead = acl.read.ubus['luci-capture-proxy'].slice().sort();
const aclWrite = acl.write.ubus['luci-capture-proxy'].slice().sort();
assert.deepEqual(aclRead, [ 'ca_cert', 'diagnose', 'get_config', 'get_flow', 'get_flow_content', 'list_clients', 'list_flows', 'status' ].sort());
assert.deepEqual(aclWrite, [ 'apply_config', 'clear_flows', 'test_upstream' ].sort());
assert.deepEqual(aclRead.concat(aclWrite).sort(), rpcdMethods);
ok('ACL read/write 分离且覆盖全部 rpc 方法');

const menu = JSON.parse(read(MENU));
const viewPaths = {};
const expectedPages = [ 'overview', 'devices', 'flows', 'upstreams', 'plugins', 'settings', 'diagnose' ];
Object.keys(menu).forEach(function(key) {
	const action = menu[key].action;
	if (action && action.type === 'view') {
		viewPaths[action.path] = key;
		assert.ok(menu[key].depends && menu[key].depends.acl && menu[key].depends.acl.indexOf('luci-capture-proxy') >= 0);
	}
});
expectedPages.forEach(function(page) {
	const viewPath = 'capture-proxy/' + page;
	assert.ok(viewPaths[viewPath], 'menu 缺少 ' + viewPath);
	assert.ok(fs.existsSync(path.join(ROOT, VIEW_DIR, page + '.js')), '缺少视图 ' + page + '.js');
});
assert.ok(Object.keys(viewPaths).length >= 7);
ok('菜单至少 7 个页面且视图文件存在');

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
assert.ok(stopBody.indexOf('while [ "$i" -lt "$GUARD_CLEANUP_WAIT_SECONDS" ] && [ -e "$GUARD_STATE" ]') > stopBody.indexOf('procd_kill "$name" manager'));
assert.ok(stopBody.indexOf('procd_kill "$name" guard') > stopBody.indexOf('[ -e "$GUARD_STATE" ]'));
assert.ok(initSource.indexOf('TERM_TIMEOUT_SECONDS=') >= 0);
assert.ok(managerInstance.indexOf('procd_set_param term_timeout "$TERM_TIMEOUT_SECONDS"') >= 0);
assert.ok(guardInstance.indexOf('procd_set_param term_timeout "$TERM_TIMEOUT_SECONDS"') >= 0);
{
	const stopBudgetMatch = /startStopTimeout\s*=\s*(\d+)\s*\*\s*time\.Second/.exec(read('internal/manager/manager.go'));
	const termTimeoutMatch = /TERM_TIMEOUT_SECONDS=(\d+)/.exec(initSource);
	const managerWaitMatch = /MANAGER_STOP_WAIT_SECONDS=(\d+)/.exec(initSource);
	assert.ok(stopBudgetMatch, 'manager.go 缺少 startStopTimeout');
	assert.ok(termTimeoutMatch && managerWaitMatch, 'init.d 缺少停止等待常量');
	assert.ok(Number(termTimeoutMatch[1]) > Number(stopBudgetMatch[1]), 'procd term_timeout 必须大于 manager 内部停止预算');
	assert.ok(Number(termTimeoutMatch[1]) <= Number(managerWaitMatch[1]), 'procd term_timeout 不应超过脚本停止等待');
}
ok('init.d 包含 START=90、manager/guard 双实例、停止顺序、guard 清理等待与 term_timeout');

const settingsSource = read(path.join(VIEW_DIR, 'settings.js'));
assert.ok(settingsSource.indexOf('修改后需重启 manager 生效') >= 0);
ok('settings 标注 flow_queue_size 需重启 manager');

const viewFiles = expectedPages.map(function(page) { return path.join(VIEW_DIR, page + '.js'); });
for (const file of [ path.join(VIEW_DIR, 'common.js') ].concat(viewFiles)) {
	const source = read(file);
	assert.ok(!/tls_aia|tls_emudhra/.test(source), '前端不应写死插件 ID 列表: ' + file);
	assert.ok(!/console\.log/.test(source), '前端不应输出日志: ' + file);
}
ok('前端不写死插件 ID、无 console.log');

// RPC_SPEC 与 rpcd list 参数名一致
{
	const loaded = loadCommon(function(method) { return { result: null }; });
	Object.keys(loaded.mod.RPC_SPEC).forEach(function(method) {
		assert.ok(rpcdList[method], 'rpcd list 缺少 ' + method);
		assert.deepEqual(loaded.mod.RPC_SPEC[method].slice().sort(), Object.keys(rpcdList[method]).sort(),
			'参数名不一致: ' + method);
	});
	ok('common RPC_SPEC 与 rpcd list 参数名逐项一致');
}

// ---------- common.js 行为测试 ----------
await (async function envelopeTest() {
	const loaded = loadCommon(function(method) {
		if (method === 'status')
			return { result: { revision: 3 } };
		if (method === 'get_config')
			return envelopeError('revision_conflict', '配置版本已变化', { current_revision: 4 });
		return { result: null };
	});

	assert.deepEqual(await loaded.mod.call('status', {}), { revision: 3 });
	await assert.rejects(loaded.mod.call('get_config', {}), function(err) {
		return err.code === 'revision_conflict' && err.message === '配置版本已变化' && err.details.current_revision === 4;
	});
	ok('响应包解包 {result} / {error}');

	const bad = loadCommon(function() { return { result: 1, unexpected: true }; });
	assert.deepEqual(await bad.mod.call('status', {}), 1);
	const bad2 = loadCommon(function() { return { something: 'else' }; });
	await assert.rejects(bad2.mod.call('status', {}), function(err) { return err.code === 'invalid_response'; });
	ok('异常响应包被拒绝');
})();

await (async function riskRetryTest() {
	let applyCalls = 0;
	const loaded = loadCommon(function(method, params) {
		if (method === 'apply_config') {
			applyCalls++;
			if (applyCalls === 1)
				return envelopeError('risk_acknowledgement_required', '关闭 eMudhra 安全基线需要显式确认风险', {
					devices: [ { mac: '02:00:00:00:00:01', name: '手机' } ]
				});
			return { result: { revision: 2, config: { revision: 2 } } };
		}
		throw new Error('unexpected ' + method);
	}, 'confirm');

	const result = await loaded.mod.applyConfig({ revision: 1, capture_enabled: false }, 1, { successMessage: '已应用' });
	assert.equal(result.revision, 2);
	assert.equal(applyCalls, 2);
	const applyCallList = loaded.calls.filter(function(call) { return call.method === 'apply_config'; });
	assert.equal(applyCallList[0].params.risk_acknowledged, false);
	assert.equal(applyCallList[1].params.risk_acknowledged, true);
	assert.equal(applyCallList[0].params.expected_revision, 1);
	assert.equal(applyCallList[1].params.expected_revision, 1);
	assert.equal(loaded.uiState.modals.indexOf('确认风险') >= 0, true);
	ok('risk_acknowledgement_required：展示设备、确认后以 risk_acknowledged=true 重试一次');
})();

await (async function riskCancelTest() {
	let applyCalls = 0;
	const loaded = loadCommon(function(method) {
		if (method === 'apply_config') {
			applyCalls++;
			return envelopeError('risk_acknowledgement_required', '需要确认风险', {
				devices: [ { mac: '02:00:00:00:00:01', name: '手机' } ]
			});
		}
		return { result: null };
	}, 'cancel');

	await assert.rejects(loaded.mod.applyConfig({ revision: 1 }, 1, {}), function(err) {
		return err.cancelled === true && err.code === 'cancelled';
	});
	assert.equal(applyCalls, 1);
	assert.equal(loaded.uiState.notifications.filter(function(n) { return n.type === 'error'; }).length, 0);
	ok('取消风险确认不会重试且不产生错误提示');
})();

await (async function conflictTest() {
	let applyCalls = 0;
	let conflictCalls = 0;
	const fresh = { revision: 5, config: { revision: 5, capture_enabled: true } };
	const loaded = loadCommon(function(method) {
		if (method === 'apply_config') {
			applyCalls++;
			return envelopeError('revision_conflict', '配置版本已变化', { current_revision: 5 });
		}
		if (method === 'get_config')
			return { result: fresh };
		throw new Error('unexpected ' + method);
	});

	const store = { revision: 1, config: { revision: 1, capture_enabled: false } };
	await assert.rejects(loaded.mod.saveConfig(store, { revision: 1, capture_enabled: true }, {
		onConflictReload: function(next) { conflictCalls++; assert.deepEqual(next, fresh); }
	}), function(err) {
		return err.code === 'revision_conflict';
	});
	assert.equal(applyCalls, 1);
	assert.equal(conflictCalls, 1);
	assert.equal(store.revision, 5);
	assert.deepEqual(store.config, fresh.config);
	assert.ok(loaded.uiState.notifications.some(function(n) {
		return n.type === 'warning' && n.text.indexOf('已重新加载配置') >= 0;
	}));
	ok('revision_conflict：重新 get_config、更新 store 并提示');
})();

await (async function passwordTest() {
	const loaded = loadCommon(function() { return { result: null }; });
	const common = loaded.mod;

	const existing = { id: 'p1', password_set: true, tls: {}, name: 'x' };
	common.applyUpstreamPassword(existing, '', false);
	assert.equal(existing.password, '');
	assert.equal(existing.password_set, true);
	assert.equal(JSON.stringify(existing).indexOf('secret') < 0, true);

	common.applyUpstreamPassword(existing, 'new-secret', false);
	assert.equal(existing.password, 'new-secret');
	assert.equal(existing.password_set, false);

	const fresh = { id: 'p2' };
	common.applyUpstreamPassword(fresh, '', false);
	assert.equal('password' in fresh, false);
	assert.equal('password_set' in fresh, false);

	common.applyUpstreamPassword(existing, 'ignored-secret', true);
	assert.equal(existing.password, '');
	assert.equal(existing.password_set, false);
	ok('密码保留：空密码保持 password_set=true / 新密码替换 / 清除已保存密码 / 新上游无密码');
})();

await (async function helpersTest() {
	const loaded = loadCommon(function() { return { result: null }; });
	const common = loaded.mod;

	assert.equal(common.validateMAC('02:00:00:00:00:01'), '02:00:00:00:00:01');
	assert.equal(common.validateMAC('AA-BB-CC-DD-EE-FF'), 'aa:bb:cc:dd:ee:ff');
	assert.equal(common.validateMAC('0200.0000.0001'), '02:00:00:00:00:01');
	assert.throws(function() { common.validateMAC('01:00:00:00:00:01'); }, /组播/);
	assert.throws(function() { common.validateMAC('00:00:00:00:00:00'); }, /全零/);
	assert.throws(function() { common.validateMAC('02:00:00:00:00'); }, /格式/);

	assert.deepEqual(common.parseJSONParams(' {"a": {"b": 1}} ', 'x'), { a: { b: 1 } });
	assert.equal(common.parseJSONParams('   ', 'x'), undefined);
	assert.throws(function() { common.parseJSONParams('{bad', '插件参数'); }, /不是合法 JSON/);
	assert.deepEqual(common.parseLines(' a.com\n\n *.b.com \r\n'), [ 'a.com', '*.b.com' ]);

	const text = common.decodeBodySample(Buffer.from('hello, 世界').toString('base64'));
	assert.equal(text.kind, 'text');
	assert.equal(text.text, 'hello, 世界');
	assert.equal(text.bytes, Buffer.byteLength('hello, 世界'));

	const binary = common.decodeBodySample(Buffer.from([ 0, 1, 2, 0xff ]).toString('base64'));
	assert.equal(binary.kind, 'base64');
	assert.ok(binary.text.length > 0);
	const broken = common.decodeBodySample('not-base64-@@@');
	assert.equal(broken.kind, 'base64');
	assert.equal(common.decodeBodySample(null).kind, 'empty');
	ok('MAC/插件 JSON/正文 base64 安全解码/文本行解析');
})();

await (async function notificationSignatureTest() {
	for (const signature of [ 'legacy', 'modern' ]) {
		const loaded = loadCommon(function() { return { result: null }; }, 'none', signature);
		assert.equal(loaded.ui.addNotification.length, signature === 'legacy' ? 3 : 2, '通知 mock 签名长度错误');
		for (const type of [ 'error', 'warning', 'info' ]) {
			loaded.mod.notify(type, '提示-' + type);
			const notification = loaded.uiState.notifications[loaded.uiState.notifications.length - 1];
			assert.equal(notification.title, null);
			assert.equal(notification.text, '提示-' + type);
			assert.ok(notification.classes.indexOf(type) >= 0, signature + ' 未通过 class 传递 ' + type);
			if (signature === 'legacy')
				assert.equal(notification.timeout, null);
		}
	}
	ok('通知 API 兼容：按 addNotification.length 传参，error/warning/info 以 class 传递且保留文本');
})();

await (async function dialogScopeTest() {
	const loaded = loadCommon(function() { return { result: null }; });
	loaded.mod.dialog('Flow 详情', [
		E('div', { 'class': 'cp-scroll' }, [
			E('pre', { 'class': 'cp-pre' }, [ 'base64'.repeat(100) ])
		])
	], [ { label: '取消', value: null } ]);
	assert.equal(loaded.uiState.dialogs.length, 1);
	const modalChildren = loaded.uiState.dialogs[0].children;
	const seen = { 'cp-dialog': false, 'cp-scroll': false, 'cp-pre': false, 'cp-actions': false };
	walkWithAncestors(modalChildren, [], function(node, ancestors) {
		classList(node).forEach(function(name) {
			if (!Object.prototype.hasOwnProperty.call(seen, name))
				return;
			seen[name] = true;
			assert.ok(ancestors.some(function(ancestor) { return hasClass(ancestor, 'capture-proxy-page'); }),
				name + ' 缺少 capture-proxy-page 祖先容器');
		});
	});
	Object.keys(seen).forEach(function(name) {
		assert.ok(seen[name], '弹窗缺少 ' + name + ' 节点');
	});
	let footerScoped = false;
	walkWithAncestors(modalChildren, [], function(node, ancestors) {
		if (!hasClass(node, 'cp-actions'))
			return;
		footerScoped = ancestors.some(function(ancestor) {
			return hasClass(ancestor, 'capture-proxy-page') && hasClass(ancestor, 'cp-modal');
		});
	});
	assert.ok(footerScoped, '弹窗 footer 应位于 cp-modal 容器下以便右对齐');

	const previousDocument = globalThis.document;
	const styleNodes = [];
	try {
		globalThis.document = {
			getElementById() { return null; },
			createElement(tag) {
				return { tag: tag, children: [], appendChild(child) { this.children.push(child); } };
			},
			createTextNode(text) { return { text: text }; },
			head: { appendChild(node) { styleNodes.push(node); } }
		};
		loaded.mod.ensureStyle();
	} finally {
		if (previousDocument === undefined)
			delete globalThis.document;
		else
			globalThis.document = previousDocument;
	}
	assert.equal(styleNodes.length, 1);
	const css = styleNodes[0].children.map(function(child) { return child.text; }).join('\n');
	assert.ok(css.indexOf('.capture-proxy-page .cp-dialog { max-width: 62em; }') >= 0);
	assert.ok(css.indexOf('.capture-proxy-page .cp-actions { display: flex; flex-wrap: wrap; gap: .4em; align-items: center; }') >= 0);
	assert.ok(css.indexOf('.capture-proxy-page.cp-modal > .cp-actions { justify-content: flex-end; }') >= 0);
	assert.ok(/\.capture-proxy-page \.cp-pre \{[^}]*white-space: pre-wrap[^}]*word-break: break-all[^}]*max-height: 320px[^}]*overflow: auto/.test(css));
	assert.ok(/\.capture-proxy-page \.cp-scroll \{[^}]*max-height: 70vh[^}]*overflow: auto/.test(css));
	assert.ok(!/(^|\n)\s*\.modal\b/.test(css), '不应添加全局 .modal 规则');
	ok('弹窗节点位于 capture-proxy-page 容器内，cp-* 样式可匹配且 footer 右对齐不改变普通 cp-actions');
})();

await (async function diagnoseMacTest() {
	const diagnoseCalls = [];
	const loaded = loadView('diagnose', function(method, params) {
		if (method === 'diagnose') {
			diagnoseCalls.push(params);
			return { result: { path: 'not_captured' } };
		}
		return { result: null };
	});
	const view = loaded.view;
	view.draw = function() {};

	function setForm(mac) {
		view.deviceInput = { value: mac };
		view.destinationInput = { value: '93.184.216.34' };
		view.portInput = { value: '443' };
		view.sniInput = { value: 'example.com' };
		view.hostInput = { value: '' };
		view.methodInput = { value: '' };
		view.alpnInput = { value: 'h2,http/1.1' };
		view.echInput = { checked: false };
	}

	[
		[ '02:00:00:00:00:01', '02:00:00:00:00:01' ],
		[ '02-00-00-00-00-01', '02:00:00:00:00:01' ],
		[ '0200.0000.0001', '02:00:00:00:00:01' ],
		[ 'AA:BB:CC:DD:EE:FF', 'aa:bb:cc:dd:ee:ff' ],
		[ 'AA-BB-CC-DD-EE-FF', 'aa:bb:cc:dd:ee:ff' ],
		[ 'aabb.ccdd.eeff', 'aa:bb:cc:dd:ee:ff' ]
	].forEach(function(pair) {
		setForm(pair[0]);
		assert.equal(view.readForm().device_mac, pair[1], 'MAC 规范化失败: ' + pair[0]);
	});

	setForm('   ');
	assert.equal(view.readForm().device_mac, '', '空 MAC 应保持未配置语义');
	[ 'not-a-mac', '00:00:00:00:00:00', '01:00:00:00:00:01' ].forEach(function(mac) {
		setForm(mac);
		assert.throws(function() { view.readForm(); }, /MAC/);
	});

	setForm('AA-BB-CC-DD-EE-FF');
	await view.diagnose();
	assert.equal(diagnoseCalls.length, 1);
	assert.equal(diagnoseCalls[0].device_mac, 'aa:bb:cc:dd:ee:ff');
	ok('诊断 readForm：MAC 规范化、空值未配置、非法输入报错并发送规范化 MAC');
})();

await (async function upstreamFormTest() {
	function makeConfig() {
		return {
			revision: 1,
			devices: [],
			routes: [],
			route_defaults: {},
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

	const captured = [];
	function makeHarness() {
		const loaded = loadView('upstreams', function(method, params) {
			if (method === 'apply_config') {
				captured.push(params);
				return { result: { revision: 2, config: params.config } };
			}
			if (method === 'status')
				return { result: {} };
			if (method === 'get_config')
				return { result: { revision: 2, config: makeConfig() } };
			return { result: null };
		});
		loaded.view.refresh = function() { return Promise.resolve(); };
		loaded.view.store = { revision: 1, config: makeConfig() };
		return loaded;
	}

	const structure = makeHarness();
	structure.view.upstreamEditor = { id: 'p1' };
	const savedNodes = structure.view.buildUpstreamEditor();
	assert.ok(structure.view.upstreamEditor.clearPasswordInput, '已保存密码上游应显示清除选项');
	assert.equal(structure.view.upstreamEditor.clearPasswordInput.attrs.type, 'checkbox');
	assert.ok(textOf(savedNodes).indexOf('清除已保存密码') >= 0);
	assert.equal(structure.view.upstreamEditor.passwordInput.attrs.value, '', '密码输入不应回显');
	structure.view.upstreamEditor = { id: 'p2' };
	const unsetNodes = structure.view.buildUpstreamEditor();
	assert.equal(structure.view.upstreamEditor.clearPasswordInput, null);
	assert.ok(textOf(unsetNodes).indexOf('清除已保存密码') < 0, '未设置密码时不应显示清除选项');

	function editorValues(overrides) {
		return Object.assign({
			id: 'p1', idInput: { value: 'p1' }, nameInput: { value: '有密码' }, schemeSelect: { value: 'https' },
			hostInput: { value: 'proxy.example.com' }, portInput: { value: '8443' }, usernameInput: { value: 'user' },
			passwordInput: { value: '' }, clearPasswordInput: { checked: false },
			caInput: { value: 'OLD-CA' }, serverNameInput: { value: 'old.example.com' }, timeoutInput: { value: '10s' }
		}, overrides || {});
	}

	async function save(overrides) {
		const loaded = makeHarness();
		loaded.view.upstreamEditor = editorValues(overrides);
		await loaded.view.saveUpstream();
		const params = captured[captured.length - 1];
		return params.config.upstreams.filter(function(upstream) { return upstream.id === 'p1'; })[0];
	}

	const kept = await save();
	assert.equal(kept.password, '');
	assert.equal(kept.password_set, true);
	const replaced = await save({ passwordInput: { value: 'new-secret' } });
	assert.equal(replaced.password, 'new-secret');
	assert.equal(replaced.password_set, false);
	const cleared = await save({ passwordInput: { value: 'ignored-secret' }, clearPasswordInput: { checked: true } });
	assert.equal(cleared.password, '');
	assert.equal(cleared.password_set, false);

	for (const scheme of [ 'http', 'socks5' ]) {
		const changed = await save({ schemeSelect: { value: scheme } });
		assert.equal('ca' in changed.tls, false, scheme + ' 应清理 tls.ca');
		assert.equal('server_name' in changed.tls, false, scheme + ' 应清理 tls.server_name');
	}
	ok('上游表单：密码保留/替换/清除且不回显，切换非 https 清理 TLS 字段');
})();

await (async function pluginsCaptureStateTest() {
	const loaded = loadView('plugins', function() { return { result: null }; });
	loaded.view.store = {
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
	const nodes = loaded.view.build();
	assert.ok(textOf(nodes).indexOf('捕获状态') >= 0);

	function assertState(name, label, enabledText) {
		const row = findRowByText(nodes, name);
		assert.ok(row, '缺少设备行 ' + name);
		const cells = row.children.filter(function(child) { return child.tag === 'td'; });
		assert.equal(cells.length, 4);
		const cellText = textOf(cells[1]);
		assert.ok(cellText.indexOf(label) >= 0, name + ' 捕获状态应为 ' + label + '，实际 ' + cellText);
		assert.ok(cellText.indexOf('配置启用：' + enabledText) >= 0, name + ' 配置启用说明错误: ' + cellText);
	}

	assertState('设备甲', '捕获中', '是');
	assertState('设备乙', '未捕获', '是');
	assertState('设备丙', '停用', '否');
	ok('插件页捕获列以 capture_active 为主并保留配置启用状态');
})();

await (async function pluginsProtocolSectionTest() {
	const loaded = loadView('plugins', function() { return { result: null }; });
	loaded.view.store = {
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
	const nodes = loaded.view.build();
	const text = textOf(nodes);
	assert.ok(text.indexOf('协议内容插件') >= 0);
	assert.ok(text.indexOf('状态接口未返回 TLS 修复插件信息') >= 0);
	assert.ok(text.indexOf('SSE 事件解析') >= 0);
	assert.ok(text.indexOf('WebSocket 内容解析') >= 0);
	assert.ok(text.indexOf('已编译') >= 0);
	assert.ok(text.indexOf('plugin_protocol_sse') >= 0);
	assert.ok(text.indexOf('当前二进制未编译该插件') >= 0);
	assert.ok(text.indexOf('没有设备级开关') >= 0 || text.indexOf('运行时没有启停') >= 0);
	ok('插件页展示协议内容插件目录与可用性');
})();

await (async function settingsLimitsTest() {
	const loaded = loadView('settings', function() { return { result: null }; });
	loaded.view.store = {
		status: {},
		config: {
			network: {},
			dns: {},
			proxy: { capture_ports: [] },
			limits: {},
			flows: {},
			plugins: {}
		}
	};
	const nodes = loaded.view.build();
	const expectedSniMax = 32 * 1024;
	const expectedBodyMax = 128 * 1024;
	assert.equal(loaded.view.sniLimitInput.attrs.max, expectedSniMax);
	assert.equal(loaded.view.bodySampleMaxInput.attrs.max, expectedBodyMax);
	const text = textOf(nodes);
	assert.ok(text.indexOf('ClientHello') >= 0 && text.indexOf('MITM HTTP 请求头') >= 0 && text.indexOf('上游响应头') >= 0,
		'SNI 上限提示需反映实际读取用途');
	assert.ok(text.indexOf('上限 ' + expectedSniMax + ' 字节') >= 0, 'SNI 上限提示需写明最大值');
	assert.ok(text.indexOf('请求与响应各自最多采样') >= 0, '正文采样提示需写明请求/响应各自上限');
	assert.ok(text.indexOf('上限 ' + expectedBodyMax + ' 字节') >= 0, '正文采样提示需写明最大值');
	ok('设置页 SNI/正文上限包含 max 属性与准确提示文本');
})();

await (async function settingsMCPTest() {
	function fillInputs(view, mcp) {
		view.captureInput.checked = false;
		view.lanInput.value = '';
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

	const loaded = loadView('settings', function() { return { result: null }; });
	const mcpConfig = {
		enabled: true,
		listen: '192.168.1.1:8787',
		token_set: true
	};
	loaded.view.store = {
		status: {
			mcp: {
				running: true,
				listen: '192.168.1.1:8787',
				restart_required: false
			}
		},
		config: {
			network: {},
			dns: {},
			proxy: { capture_ports: [] },
			limits: {},
			flows: {},
			plugins: {},
			mcp: mcpConfig
		}
	};
	let nodes = loaded.view.build();
	fillInputs(loaded.view, mcpConfig);
	let text = textOf(nodes);
	assert.ok(text.indexOf('MCP 只读分析') >= 0, '设置页缺少 MCP 分区');
	assert.ok(text.indexOf('监听中：192.168.1.1:8787') >= 0, '运行状态需显示实际监听');
	assert.equal(loaded.view.mcpTokenInput.attrs.value, '', '令牌输入不得回显');
	assert.ok(String(loaded.view.mcpTokenInput.attrs.placeholder).indexOf('已设置令牌') >= 0,
		'已设置令牌时应提示留空保持不变');

	let config = loaded.view.collect();
	assert.equal(config.mcp.token, '', '留空提交不应带回旧令牌');
	assert.equal(config.mcp.token_set, true, '留空提交必须保留已设置标记');

	loaded.view.store.status.mcp = {
		running: false,
		restart_required: true,
		last_error: 'listen tcp4: bind failed'
	};
	nodes = loaded.view.build();
	fillInputs(loaded.view, mcpConfig);
	text = textOf(nodes);
	assert.ok(text.indexOf('当前未监听') >= 0 && text.indexOf('需重启') >= 0, '需重启状态应明确提示');
	assert.ok(text.indexOf('listen tcp4: bind failed') >= 0, '运行状态应透出最近错误');

	let generateButton = null;
	walk(nodes, function(node) {
		if (!generateButton && node.tag === 'button' && textOf(node) === '生成令牌')
			generateButton = node;
	});
	assert.ok(generateButton, '设置页缺少生成令牌按钮');
	generateButton.attrs.click({ currentTarget: generateButton });
	await flushTasks();
	const generatedToken = loaded.view.mcpTokenInput.value;
	assert.match(generatedToken, /^[0-9a-f]{64}$/, '生成的令牌应为足够长度的随机十六进制文本');
	config = loaded.view.collect();
	assert.equal(config.mcp.token, generatedToken, '新生成令牌应进入提交配置');
	assert.equal(config.mcp.token_set, false, '显式新令牌应清除沿用标记');
	ok('设置页 MCP 令牌只写不回显、可生成且状态区分重启');

	const unmet = loadView('settings', function() { return { result: null }; });
	unmet.view.store = {
		status: {},
		config: {
			network: {},
			dns: {},
			proxy: { capture_ports: [] },
			limits: {},
			flows: {},
			plugins: {},
			mcp: { enabled: false, listen: '127.0.0.1:8787', token_set: false }
		}
	};
	unmet.view.build();
	fillInputs(unmet.view, { enabled: false, listen: '127.0.0.1:8787' });
	unmet.view.mcpEnabledInput.checked = true;
	assert.throws(function() { unmet.view.collect(); }, /访问令牌/, '启用 MCP 但没有令牌时应阻止保存');
	ok('设置页启用 MCP 但无令牌时拒绝提交');

	const clearable = loadView('settings', function() { return { result: null }; });
	clearable.view.store = {
		status: {},
		config: {
			network: {},
			dns: {},
			proxy: { capture_ports: [] },
			limits: {},
			flows: {},
			plugins: {},
			mcp: { enabled: false, listen: '127.0.0.1:8787', token_set: true }
		}
	};
	clearable.view.build();
	fillInputs(clearable.view, { enabled: false, listen: '127.0.0.1:8787' });
	assert.ok(clearable.view.mcpClearTokenInput, '已保存令牌时应提供清除选项');
	clearable.view.mcpClearTokenInput.checked = true;
	const clearedMCP = clearable.view.collect();
	assert.equal(clearedMCP.mcp.token, '', '清除令牌不应提交旧令牌');
	assert.equal(clearedMCP.mcp.token_set, false, '清除令牌必须清除已设置标记');
	clearable.view.mcpEnabledInput.checked = true;
	assert.throws(function() { clearable.view.collect(); }, /访问令牌/, '清除令牌后启用 MCP 应阻止保存');
	ok('设置页可清除已保存的 MCP 令牌');

	const saveOptions = [];
	clearable.common.saveConfig = function(store, candidate, options) {
		saveOptions.push({ store: store, candidate: candidate, options: options });
		return Promise.resolve();
	};
	clearable.view.mcpClearTokenInput.checked = false;
	clearable.view.mcpTokenInput.value = generatedToken;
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
	ok('设置页 MCP 启停或监听变更保存时提示重启');
})();

await (async function conflictWaitTest() {
	let resolveRefresh;
	const gate = new Promise(function(resolve) { resolveRefresh = resolve; });
	let callbackCalled = false;
	const loaded = loadCommon(function(method) {
		if (method === 'apply_config')
			return envelopeError('revision_conflict', '配置版本已变化', { current_revision: 5 });
		if (method === 'get_config')
			return { result: { revision: 5, config: { revision: 5 } } };
		throw new Error('unexpected ' + method);
	});
	const store = { revision: 1, config: { revision: 1 } };
	let settled = false;
	const saving = loaded.mod.saveConfig(store, { revision: 1 }, {
		onConflictReload: function(next) {
			callbackCalled = true;
			assert.equal(next.revision, 5);
			return gate;
		}
	});
	saving.then(function() { settled = true; }, function() { settled = true; });
	await flushTasks();
	assert.equal(callbackCalled, true);
	assert.equal(settled, false, 'refresh 未完成前不应结束错误处理');
	assert.equal(loaded.uiState.notifications.filter(function(n) { return n.type === 'warning'; }).length, 0);
	assert.equal(store.revision, 1, 'refresh 完成前 store.revision 应保持旧值');
	resolveRefresh();
	await assert.rejects(saving, function(err) {
		return err.code === 'revision_conflict' && err.reported === true;
	});
	assert.equal(store.revision, 5, 'refresh 成功后 store.revision 才更新');
	assert.deepEqual(store.config, { revision: 5 });
	assert.ok(loaded.uiState.notifications.some(function(n) {
		return n.type === 'warning' && n.text.indexOf('已重新加载配置') >= 0;
	}));

	let rejectRefresh;
	const failingGate = new Promise(function(resolve, reject) { rejectRefresh = reject; });
	const refreshError = new Error('刷新失败');
	let reportedRefreshError = null;
	const failed = loadCommon(function(method) {
		if (method === 'apply_config')
			return envelopeError('revision_conflict', '配置版本已变化', { current_revision: 6 });
		if (method === 'get_config')
			return { result: { revision: 6, config: { revision: 6 } } };
		throw new Error('unexpected ' + method);
	});
	const failedStore = { revision: 1, config: { revision: 1 } };
	const failedSaving = failed.mod.saveConfig(failedStore, { revision: 1 }, {
		onConflictReload: function() {
			reportedRefreshError = failed.mod.notifyError(refreshError);
			return failingGate;
		}
	});
	const failedCheck = assert.rejects(failedSaving, function(err) {
		return err.code === 'revision_conflict' && err.reported === true;
	});
	await flushTasks();
	assert.equal(failedStore.revision, 1);
	assert.ok(reportedRefreshError);
	rejectRefresh(reportedRefreshError);
	await failedCheck;
	assert.equal(failedStore.revision, 1, 'refresh 失败后 store.revision 应保持旧值');
	assert.equal(failed.uiState.notifications.filter(function(n) {
		return n.type === 'error' && n.text.indexOf('刷新失败') >= 0;
	}).length, 1, '页面已提示的刷新错误不应重复提示');
	assert.ok(!failed.uiState.notifications.some(function(n) {
		return n.text.indexOf('已重新加载配置') >= 0;
	}), '刷新失败不得出现已重新加载配置提示');
	assert.ok(failed.uiState.notifications.some(function(n) {
		return n.type === 'warning' && n.text.indexOf('手动刷新') >= 0;
	}), '刷新失败应提示手动刷新');
	ok('revision_conflict：等待 refresh 成功后才更新 store 并提示，失败保持旧值且提示手动刷新');
})();

await (async function pageRefreshFailureTest() {
	const pages = [ 'overview', 'devices', 'upstreams', 'settings', 'plugins', 'flows', 'diagnose' ];
	for (const page of pages) {
		const loaded = loadView(page, function(method) {
			if (method === 'status' || method === 'get_config' || method === 'list_clients')
				return Promise.reject(new Error('刷新失败-' + page));
			return { result: null };
		});
		const originalStore = { marker: page };
		loaded.view.store = originalStore;
		if (page === 'flows') {
			loaded.view.state = {
				filters: { device_mac: '', host: '', upstream: '', since: '', until: '', limit: 20 },
				offset: 0,
				flows: [],
				lastCount: 0
			};
		}
		let rejection = null;
		try {
			await loaded.view.refresh();
		} catch (err) {
			rejection = err;
		}
		assert.ok(rejection, page + ' refresh 失败应 reject');
		assert.equal(rejection.message, '刷新失败-' + page);
		assert.equal(rejection.reported, true);
		assert.equal(loaded.view.store, originalStore, page + ' refresh 失败不应替换 store');
		assert.equal(loaded.uiState.notifications.filter(function(n) {
			return n.type === 'error' && n.text.indexOf('刷新失败-' + page) >= 0;
		}).length, 1, page + ' refresh 失败应只提示一次');
	}

	const partial = loadView('flows', function(method) {
		if (method === 'status')
			return { result: {} };
		if (method === 'get_config')
			return { result: { revision: 9, config: { revision: 9 } } };
		if (method === 'list_flows')
			return Promise.reject(new Error('列表加载失败'));
		return { result: null };
	});
	const originalStore = { revision: 1, config: { revision: 1 }, status: {} };
	partial.view.store = originalStore;
	partial.view.state = {
		filters: { device_mac: '', host: '', upstream: '', since: '', until: '', limit: 20 },
		offset: 0,
		flows: [],
		lastCount: 0
	};
	await assert.rejects(partial.view.refresh(), function(err) {
		return err.message === '列表加载失败' && err.reported === true;
	});
	assert.equal(originalStore.revision, 1, 'flows refresh 列表失败时不得更新 revision');
	assert.equal(originalStore.config.revision, 1, 'flows refresh 列表失败时不得替换 config');
	ok('全部页面 refresh 失败时 reject、保留旧 store 且只提示一次');
})();

await (async function flowsLightListAndDetailTest() {
	const lightFlow = {
		id: 'flow-light-1',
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
	const fullFlow = Object.assign({}, lightFlow, {
		route_id: 'route-1',
		request_headers: { 'X-Test': [ 'abc' ] },
		response_headers: { 'Content-Type': [ 'text/plain' ] },
		request_body_sample: Buffer.from('hello detail').toString('base64'),
		response_body_sample: Buffer.from('response body').toString('base64')
	});
	const getFlowCalls = [];
	let resolveDetail = null;
	const loaded = loadFlowsView(function(method, params) {
		if (method === 'get_flow') {
			getFlowCalls.push(params);
			return new Promise(function(resolve) { resolveDetail = resolve; });
		}
		return { result: null };
	});
	loaded.view.state.flows = [ lightFlow ];
	loaded.view.state.lastCount = 1;

	const listNodes = loaded.view.build();
	const listText = textOf(listNodes);
	assert.ok(listText.indexOf('example.com') >= 0);
	assert.ok(listText.indexOf('/light') >= 0);
	assert.equal(getFlowCalls.length, 0);
	assert.equal(loaded.uiState.dialogs.length, 0);
	ok('flows 列表用轻量数据渲染且不提前读取详情');

	const detailButton = findDetailButtons(listNodes)[0];
	assert.ok(detailButton, '缺少详情按钮');
	detailButton.attrs.click({ currentTarget: detailButton });
	await flushTasks();
	assert.equal(getFlowCalls.length, 1);
	assert.deepEqual(getFlowCalls[0], { id: 'flow-light-1' });
	assert.equal(loaded.uiState.dialogs.length, 0);

	detailButton.attrs.click({ currentTarget: detailButton });
	const anotherButton = findDetailButtons(loaded.view.build())[0];
	anotherButton.attrs.click({ currentTarget: anotherButton });
	await flushTasks();
	assert.equal(getFlowCalls.length, 1);
	assert.equal(loaded.uiState.dialogs.length, 0);
	ok('详情请求在途时重复点击不会重复调用或弹窗');

	resolveDetail({ result: { flow: fullFlow } });
	await flushTasks();
	assert.equal(loaded.uiState.dialogs.length, 1);
	assert.equal(loaded.uiState.modals[0], 'Flow 详情');
	const dialogText = textOf(loaded.uiState.dialogs[0].children);
	assert.ok(dialogText.indexOf('X-Test: abc') >= 0);
	assert.ok(dialogText.indexOf('hello detail') >= 0);
	assert.ok(dialogText.indexOf('response body') >= 0);
	ok('get_flow 成功后打开完整详情弹窗');

	const failedCalls = [];
	const failed = loadFlowsView(function(method, params) {
		if (method === 'get_flow') {
			failedCalls.push(params);
			return envelopeError('not_found', 'flow 不存在');
		}
		return { result: null };
	});
	failed.view.state.flows = [ lightFlow ];
	failed.view.state.lastCount = 1;
	const failedButton = findDetailButtons(failed.view.build())[0];
	failedButton.attrs.click({ currentTarget: failedButton });
	await flushTasks();
	assert.equal(failedCalls.length, 1);
	assert.equal(failed.uiState.dialogs.length, 0);
	assert.ok(failed.uiState.notifications.some(function(n) {
		return n.type === 'error' && n.text.indexOf('flow 不存在') >= 0;
	}));
	failedButton.attrs.click({ currentTarget: failedButton });
	await flushTasks();
	assert.equal(failedCalls.length, 2);
	ok('get_flow 失败提示错误且不打开弹窗、按钮可再次点击');
})();

await (async function flowsProtocolContentDetailTest() {
	const lightFlow = {
		id: 'flow-content-1',
		device_mac: '02:00:00:00:00:01',
		protocol: 'http1',
		host_source: 'host',
		host: 'example.com',
		method: 'GET',
		path: '/events',
		status: 200,
		duration_ms: 12,
		request_bytes: 10,
		response_bytes: 20,
		upstream: 'direct',
		started_at: '2026-01-02T03:04:05Z',
		completed_at: '2026-01-02T03:04:06Z',
		error: ''
	};
	const detailFlow = Object.assign({}, lightFlow, {
		request_headers: {},
		response_headers: { 'Content-Type': [ 'text/event-stream' ] },
		request_body_sample: '',
		response_body_sample: ''
	});
	const calls = [];
	const loaded = loadFlowsView(function(method, params) {
		calls.push({ method: method, params: params });
		if (method === 'get_flow')
			return { result: { flow: detailFlow } };
		if (method === 'get_flow_content') {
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
		return { result: null };
	});
	loaded.view.store.status = {
		protocol_plugins: [
			{ id: 'protocol_sse', name: 'SSE 事件解析' },
			{ id: 'protocol_ws', name: 'WebSocket 内容解析' }
		]
	};
	loaded.view.state.flows = [ lightFlow ];
	loaded.view.state.lastCount = 1;
	const detailButton = findDetailButtons(loaded.view.build())[0];
	detailButton.attrs.click({ currentTarget: detailButton });
	await flushTasks();
	assert.equal(loaded.uiState.dialogs.length, 1);
	const dialogText = textOf(loaded.uiState.dialogs[0].children);
	assert.ok(dialogText.indexOf('SSE 事件解析') >= 0);
	assert.ok(dialogText.indexOf('源站→客户端') >= 0);
	assert.ok(dialogText.indexOf('客户端→源站') >= 0);
	assert.ok(dialogText.indexOf('event=message') >= 0);
	assert.ok(dialogText.indexOf('hello') >= 0);
	assert.ok(dialogText.indexOf('非文本内容，显示 base64') >= 0);
	assert.ok(dialogText.indexOf(Buffer.from('binary').toString('base64')) >= 0);
	assert.ok(dialogText.indexOf('协议内容不完整：可能因采样预算、记录上限或插件异常被省略') >= 0);
	assert.ok(dialogText.indexOf('原始数据 10 B（已截断）') >= 0);
	assert.ok(calls.some(function(call) {
		return call.method === 'get_flow_content' && call.params.id === 'flow-content-1';
	}));
	ok('Flow 详情通过 get_flow_content 展示协议内容、方向与截断');

	const contentFailed = loadFlowsView(function(method) {
		if (method === 'get_flow')
			return { result: { flow: detailFlow } };
		if (method === 'get_flow_content')
			return envelopeError('internal_error', '协议内容暂不可用');
		return { result: null };
	});
	contentFailed.view.store.status = {};
	contentFailed.view.state.flows = [ lightFlow ];
	contentFailed.view.state.lastCount = 1;
	const failedButton = findDetailButtons(contentFailed.view.build())[0];
	failedButton.attrs.click({ currentTarget: failedButton });
	await flushTasks();
	assert.equal(contentFailed.uiState.dialogs.length, 1);
	const failedText = textOf(contentFailed.uiState.dialogs[0].children);
	assert.ok(failedText.indexOf('读取协议内容失败：协议内容暂不可用') >= 0);
	assert.ok(failedText.indexOf('example.com') >= 0);
	ok('协议内容读取失败时仍展示 flow 详情并提示原因');

	const emptyTruncated = loadFlowsView(function(method) {
		if (method === 'get_flow')
			return { result: { flow: detailFlow } };
		if (method === 'get_flow_content')
			return { result: { protocol_content: [], protocol_content_truncated: true } };
		return { result: null };
	});
	emptyTruncated.view.store.status = {};
	emptyTruncated.view.state.flows = [ lightFlow ];
	emptyTruncated.view.state.lastCount = 1;
	const emptyButton = findDetailButtons(emptyTruncated.view.build())[0];
	emptyButton.attrs.click({ currentTarget: emptyButton });
	await flushTasks();
	const emptyText = textOf(emptyTruncated.uiState.dialogs[0].children);
	assert.ok(emptyText.indexOf('协议内容不完整：可能因采样预算、记录上限或插件异常被省略') >= 0);
	ok('协议内容为空但已截断时仍提示内容不完整');
})();

console.log('\n全部通过：' + passed + ' 组检查');
