// 真实 Chromium 浏览器回归：静态资源来自仓库，API 为合成测试宿主，不代表真实 OpenWrt 或数据面流量。
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WEB_ROOT = path.join(ROOT, 'internal', 'web', 'assets');
const SCREENSHOT_DIR = process.env.SCREENSHOT_DIR || path.join(ROOT, '.work', 'e2e');
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

const config = {
	revision: 1,
	devices: [ { mac: '02:11:22:33:44:55', name: '测试手机', enabled: true, policies: [ 'example.com' ] } ],
	upstreams: [],
	request_modification: {
		enabled: true,
		rules: [
			{
				id: 'rule-orders',
				name: '改写订单提交请求',
				enabled: true,
				match: { host: 'example.com', methods: [ 'POST' ], path: { mode: 'prefix', value: '/api/' } },
				action: {
					method: 'PUT',
					path: '/api/changed',
					query: [ { op: 'set', name: 'source', value: 'proxy' } ],
					headers: [ { op: 'set', name: 'X-Source', value: 'capture-proxy' } ],
					body: { mode: 'json_merge', value: '{"name":"server","added":true}' }
				}
			},
			{
				id: 'rule-disabled',
				name: '停用的清理规则',
				enabled: false,
				match: {},
				action: { headers: [ { op: 'remove', name: 'X-Debug' } ] }
			}
		]
	}
};

const flow = {
	id: 'rw-demo-flow',
	connection_id: 'c-demo-1',
	scope: 'request',
	device_mac: '02:11:22:33:44:55',
	protocol: 'http1',
	host_source: 'host',
	host: 'other.example.com',
	method: 'PUT',
	path: '/api/changed?source=proxy',
	status: 200,
	duration_ms: 18,
	request_bytes: 38,
	response_bytes: 45,
	upstream: 'direct',
	upstream_kind: 'direct',
	route_id: 'r-demo',
	started_at: '2027-01-01T01:02:03Z',
	completed_at: '2027-01-01T01:02:03.018Z',
	error: '',
	rewritten: true,
	request_headers: { 'Content-Type': [ 'application/json' ], 'X-Source': [ 'capture-proxy' ] },
	response_headers: { 'Content-Type': [ 'application/json' ] },
	request_body_sample: Buffer.from('{"name":"server","added":true}').toString('base64'),
	response_body_sample: Buffer.from('{"ok":true,"source":"proxy"}').toString('base64'),
	request_rewrite: {
		body_modified: true,
		rules: [
			{ id: 'rule-orders', name: '改写订单提交请求', outcome: 'applied' },
			{ id: 'rule-disabled', name: '停用的清理规则', outcome: 'skipped', message: '规则未启用' }
		],
		original: {
			host: 'example.com',
			method: 'POST',
			path: '/api/orders?source=client',
			request_headers: { 'Content-Type': [ 'application/json' ], 'X-Debug': [ '1' ] },
			request_body_sample: Buffer.from('{"name":"client","debug":true}').toString('base64'),
			request_body_bytes: 34
		}
	}
};

flow.connection = {
	id: flow.connection_id,
	device_mac: flow.device_mac,
	protocol: flow.protocol,
	host_source: flow.host_source,
	host: flow.host,
	started_at: '2027-01-01T01:02:03Z',
	completed_at: '2027-01-01T01:02:03.018Z',
	duration_ms: 18,
	status: 'closed',
	phases: [
		{ id: 'c-demo-1-p1', connection_id: flow.connection_id, scope: 'connection', kind: 'accept',
			status: 'success', sequence: 1, started_at: '2027-01-01T01:02:03Z',
			completed_at: '2027-01-01T01:02:03.001Z', duration_ms: 1 },
		{ id: 'c-demo-1-p2', connection_id: flow.connection_id, scope: 'connection', kind: 'classify',
			status: 'success', sequence: 2, started_at: '2027-01-01T01:02:03.001Z',
			completed_at: '2027-01-01T01:02:03.002Z', duration_ms: 1, host: flow.host },
		{ id: 'c-demo-1-p3', connection_id: flow.connection_id, request_id: flow.id, scope: 'request', kind: 'request',
			status: 'success', sequence: 3, started_at: '2027-01-01T01:02:03.002Z',
			completed_at: '2027-01-01T01:02:03.003Z', duration_ms: 1, host: flow.host, method: flow.method, path: flow.path },
		{ id: 'c-demo-1-p4', connection_id: flow.connection_id, request_id: flow.id, scope: 'response', kind: 'response',
			status: 'success', sequence: 4, started_at: '2027-01-01T01:02:03.003Z',
			completed_at: '2027-01-01T01:02:03.018Z', duration_ms: 15, host: flow.host, method: flow.method, path: flow.path,
			status_code: flow.status, upstream: flow.upstream },
		{ id: 'c-demo-1-p5', connection_id: flow.connection_id, scope: 'connection', kind: 'close',
			status: 'closed', sequence: 5, started_at: '2027-01-01T01:02:03.018Z',
			completed_at: '2027-01-01T01:02:03.018Z', duration_ms: 0 }
	],
	requests: [ {
		id: flow.id,
		connection_id: flow.connection_id,
		scope: flow.scope,
		device_mac: flow.device_mac,
		protocol: flow.protocol,
		host_source: flow.host_source,
		host: flow.host,
		method: flow.method,
		path: flow.path,
		status: flow.status,
		duration_ms: flow.duration_ms,
		request_bytes: flow.request_bytes,
		response_bytes: flow.response_bytes,
		upstream: flow.upstream,
		upstream_kind: flow.upstream_kind,
		started_at: flow.started_at,
		completed_at: flow.completed_at,
		error: flow.error
	} ]
};

const mime = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'text/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.png': 'image/png',
	'.ico': 'image/x-icon'
};

function sendJson(response, status, payload) {
	response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
	response.end(JSON.stringify(payload));
}

function canonicalHeader(name) {
	return String(name).split('-').map(part => part ? part[0].toUpperCase() + part.slice(1) : part).join('-');
}

function readHeaders(source) {
	const out = {};
	Object.keys(source || {}).forEach(name => {
		if ([ 'host', 'content-length', 'transfer-encoding' ].includes(name.toLowerCase()))
			return;
		out[name] = Array.isArray(source[name]) ? source[name].map(String) : [ String(source[name]) ];
	});
	return out;
}

function setHeader(headers, op, name, value) {
	const key = canonicalHeader(name);
	const existing = Object.keys(headers).find(item => item.toLowerCase() === key.toLowerCase());
	if (op === 'remove') {
		if (existing)
			delete headers[existing];
		return;
	}
	if (op === 'set' || !existing) {
		if (existing && existing !== key)
			delete headers[existing];
		headers[key] = [ value ];
		return;
	}
	headers[existing].push(value);
}

function mergePatch(target, patch) {
	if (patch === null || typeof patch !== 'object' || Array.isArray(patch))
		return patch;
	const base = target && typeof target === 'object' && !Array.isArray(target) ? target : {};
	const out = { ...base };
	Object.keys(patch).forEach(key => {
		if (patch[key] === null)
			delete out[key];
		else
			out[key] = mergePatch(out[key], patch[key]);
	});
	return out;
}

function hostMatches(pattern, host) {
	if (!pattern)
		return true;
	if (pattern.startsWith('*.'))
		return host.endsWith(pattern.slice(1)) && host !== pattern.slice(2);
	if (pattern.startsWith('.'))
		return host === pattern.slice(1) || host.endsWith(pattern);
	return host === pattern;
}

function preview(params) {
	const parsed = new URL(params.url);
	const original = {
		method: params.method || 'GET',
		url: parsed.toString(),
		host: parsed.host,
		headers: readHeaders(params.headers),
		body: params.body || '',
		body_bytes: Buffer.byteLength(params.body || ''),
		body_truncated: false
	};
	let method = original.method;
	let host = parsed.hostname;
	let pathname = parsed.pathname;
	const query = new URLSearchParams(parsed.search);
	const headers = JSON.parse(JSON.stringify(original.headers));
	let body = original.body;
	let bodyModified = false;
	const rules = [];
	const modification = params.request_modification || {};
	(modification.rules || []).forEach(rule => {
		if (!rule.enabled)
			return;
		const match = rule.match || {};
		if (!hostMatches(match.host, host))
			return;
		if (match.methods && match.methods.length && !match.methods.includes(method.toUpperCase()))
			return;
		if (match.path && match.path.mode === 'prefix' && !pathname.startsWith(match.path.value))
			return;
		const action = rule.action || {};
		if (action.method)
			method = action.method;
		if (action.host)
			host = action.host;
		if (action.path)
			pathname = action.path;
		(action.query || []).forEach(item => {
			if (item.op === 'remove') {
				query.delete(item.name);
				return;
			}
			if (item.op === 'set')
				query.delete(item.name);
			query.append(item.name, item.value || '');
		});
		(action.headers || []).forEach(item => setHeader(headers, item.op, item.name, item.value || ''));
		if (action.body) {
			if (action.body.mode === 'replace') {
				body = action.body.value || '';
				bodyModified = true;
			} else if (action.body.mode === 'json_merge') {
				body = JSON.stringify(mergePatch(JSON.parse(body || '{}'), JSON.parse(action.body.value)));
				bodyModified = true;
			}
		}
		rules.push({ id: rule.id, name: rule.name, outcome: 'applied', message: '' });
	});
	const forwardedURL = new URL(parsed.toString());
	forwardedURL.hostname = host;
	forwardedURL.pathname = pathname;
	forwardedURL.search = query.toString();
	const forwarded = {
		method,
		url: forwardedURL.toString(),
		host: forwardedURL.host,
		headers,
		body,
		body_bytes: Buffer.byteLength(body),
		body_truncated: false
	};
	const modified = forwarded.method !== original.method || forwarded.url !== original.url ||
		JSON.stringify(forwarded.headers) !== JSON.stringify(original.headers) || forwarded.body !== original.body;
	return {
		modified,
		body_modified: bodyModified && forwarded.body !== original.body,
		effective_host: host,
		rules,
		original,
		forwarded
	};
}

function rpc(method, params) {
	switch (method) {
		case 'status':
			return {
				capture_enabled: true,
				revision: config.revision,
				protocol_plugins: [],
				devices: [ { mac: config.devices[0].mac, name: config.devices[0].name, running: true, proxy_port: 15080 } ]
			};
		case 'get_config':
			return { revision: config.revision, config };
		case 'apply_config':
			config.revision = Number(params.expected_revision) + 1;
			Object.assign(config, params.config, { revision: config.revision });
			return { revision: config.revision, config };
		case 'preview_request_rules':
			return preview(params);
		case 'list_flows':
			return { flows: [ flow ] };
		case 'flow_stats':
			return { count: 1, failed: 0, request_bytes: flow.request_bytes, response_bytes: flow.response_bytes,
				mean_ms: flow.duration_ms, max_ms: flow.duration_ms, p95_ms: flow.duration_ms,
				statuses: { '2xx': 1 } };
		case 'get_flow':
			return { flow };
		case 'get_flow_content':
			return { protocol_content: [], protocol_content_truncated: false };
		default:
			throw new Error('unexpected RPC method: ' + method);
	}
}

function serveAsset(response, relative) {
	const target = path.resolve(WEB_ROOT, relative);
	if (!target.startsWith(WEB_ROOT + path.sep) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
		sendJson(response, 404, { error: { code: 'not_found', message: 'asset not found' } });
		return;
	}
	const type = mime[path.extname(target).toLowerCase()] || 'application/octet-stream';
	response.writeHead(200, {
		'Content-Type': type,
		'Cache-Control': 'no-store',
		'Content-Security-Policy': CSP,
		'X-Content-Type-Options': 'nosniff',
		'X-Frame-Options': 'DENY',
		'Referrer-Policy': 'no-referrer'
	});
	response.end(fs.readFileSync(target));
}

function startServer(port) {
	return new Promise((resolve, reject) => {
		const server = http.createServer((request, response) => {
			const url = new URL(request.url, 'http://127.0.0.1');
			if (url.pathname === '/favicon.ico') {
				response.writeHead(204);
				response.end();
				return;
			}
			if (url.pathname === '/api/session' && request.method === 'GET') {
				sendJson(response, 200, { authenticated: true, username: 'e2e', csrf_token: 'e2e-csrf' });
				return;
			}
			if (url.pathname === '/api/rpc' && request.method === 'POST') {
				const chunks = [];
				request.on('data', chunk => chunks.push(chunk));
				request.on('end', () => {
					try {
						const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
						sendJson(response, 200, { result: rpc(body.method, body.params || {}) });
					} catch (err) {
						sendJson(response, 400, { error: { code: 'bad_request', message: err.message } });
					}
				});
				return;
			}
			if (url.pathname === '/' || url.pathname === '/index.html') {
				serveAsset(response, 'index.html');
				return;
			}
			if (url.pathname.startsWith('/assets/')) {
				serveAsset(response, decodeURIComponent(url.pathname.slice('/assets/'.length)));
				return;
			}
			sendJson(response, 404, { error: { code: 'not_found', message: 'not found' } });
		});
		server.on('error', reject);
		server.listen(port || 0, '127.0.0.1', () => resolve(server));
	});
}

function check(condition, message) {
	if (!condition)
		throw new Error(message);
}

async function assertNoPageOverflow(page, label) {
	const metrics = await page.evaluate(() => ({
		scrollWidth: document.documentElement.scrollWidth,
		innerWidth: window.innerWidth
	}));
	check(metrics.scrollWidth <= metrics.innerWidth + 1,
		`${label} 出现页面级横向溢出: ${metrics.scrollWidth} > ${metrics.innerWidth}`);
}

function attachPage(page, errors) {
	page.on('pageerror', err => errors.push('pageerror: ' + err.message));
	page.on('console', message => {
		if (message.type() === 'error')
			errors.push('console: ' + message.text());
	});
	page.on('requestfailed', request => {
		errors.push('requestfailed: ' + request.url() + ' ' + (request.failure()?.errorText || ''));
	});
	page.on('response', response => {
		if (response.status() >= 400)
			errors.push('http ' + response.status() + ': ' + response.url());
	});
}

const serveIndex = process.argv.indexOf('--serve');
if (serveIndex >= 0) {
	const port = Number(process.argv[serveIndex + 1] || 4173);
	if (!Number.isInteger(port) || port <= 0 || port > 65535)
		throw new Error('--serve 需要合法端口');
	await startServer(port);
	console.log('E2E mock server: http://127.0.0.1:' + port);
	await new Promise(() => {});
}

const server = await startServer();
const baseURL = 'http://127.0.0.1:' + server.address().port;
fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
const launchOptions = {
	headless: true,
	args: process.env.CI && process.platform === 'linux' ? [ '--no-sandbox' ] : []
};
if (process.env.PLAYWRIGHT_CHANNEL)
	launchOptions.channel = process.env.PLAYWRIGHT_CHANNEL;
const browser = await chromium.launch(launchOptions);
const errors = [];
try {
	const desktop = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
	const page = await desktop.newPage();
	attachPage(page, errors);
	await page.goto(baseURL + '/#/rewrites');
	await page.getByRole('heading', { name: '请求修改', exact: true }).waitFor();
	await page.getByText('改写订单提交请求').first().waitFor();
	check(await page.locator('h2').first().textContent() === '请求修改', '请求修改页面标题异常');
	check(await page.locator('button').evaluateAll(buttons => buttons.every(button =>
		(button.textContent || '').trim() || button.getAttribute('aria-label'))), '存在没有可访问名称的按钮');
	await page.getByLabel('方法', { exact: true }).fill('POST');
	await page.getByLabel('URL', { exact: true }).fill('https://example.com/api/orders?source=client');
	await page.getByLabel('正文', { exact: true }).fill('{"name":"client","debug":true}');
	await page.getByRole('button', { name: '测试规则', exact: true }).click();
	await page.getByText('存在净修改', { exact: true }).waitFor();
	await page.getByText('正文已修改', { exact: true }).waitFor();
	check((await page.locator('.cp-rewrite-changed').count()) > 0, '预览未标记差异字段');
	check((await page.locator('.cp-diff-section, .cp-rewrite-compare').count()) > 0, '预览未展示差异区');
	await page.locator('.cp-rewrite-preview-summary').scrollIntoViewIfNeeded();
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'rewrites-desktop.png') });
	await assertNoPageOverflow(page, '桌面请求修改页');
	await page.getByRole('link', { name: 'Flows', exact: true }).click();
	await page.getByRole('heading', { name: 'Flows', exact: true }).waitFor();
	const row = page.locator('.cp-flow-row[data-flow-id="rw-demo-flow"]');
	await row.getByText('已改写', { exact: true }).waitFor();
	await page.getByRole('button', { name: /查看详情/ }).click();
	await page.getByText('请求修改规则', { exact: true }).waitFor();
	await page.getByText('改写订单提交请求').first().waitFor();
	await page.getByText('连接生命周期', { exact: true }).waitFor();
	check(await page.locator('.cp-phase-timeline .cp-phase-item').count() === 5, '连接阶段时间线数量异常');
	check((await page.locator('.cp-phase-item').first().textContent()).includes('#1'), '连接阶段时间线顺序异常');
	await page.getByText('同一连接下的请求', { exact: true }).waitFor();
	await assertNoPageOverflow(page, '桌面 Flows 连接生命周期');
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'flows-overview-desktop.png') });
	await page.getByRole('tab', { name: '请求', exact: true }).click();
	await page.getByText('请求修改差异', { exact: true }).waitFor();
	await page.getByText('请求行', { exact: false }).first().waitFor();
	check((await page.locator('.cp-rewrite-diff .cp-diff-section').count()) >= 3, '请求差异区不完整');
	await page.screenshot({ path: path.join(SCREENSHOT_DIR, 'flows-request-diff-desktop.png') });

	const mobile = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
	const mobilePage = await mobile.newPage();
	attachPage(mobilePage, errors);
	await mobilePage.goto(baseURL + '/#/rewrites');
	await mobilePage.getByRole('heading', { name: '请求修改', exact: true }).waitFor();
	await mobilePage.getByLabel('方法', { exact: true }).fill('POST');
	await mobilePage.getByLabel('URL', { exact: true }).fill('https://example.com/api/orders?source=client');
	await mobilePage.getByLabel('正文', { exact: true }).fill('{"name":"client","debug":true}');
	await mobilePage.getByRole('button', { name: '测试规则', exact: true }).click();
	await mobilePage.getByText('存在净修改', { exact: true }).waitFor();
	const columns = await mobilePage.locator('.cp-rewrite-compare').first().evaluate(node =>
		getComputedStyle(node).gridTemplateColumns.split(' ').filter(Boolean).length);
	check(columns === 1, '移动端差异区应变为单列，实际列数 ' + columns);
	await mobilePage.locator('.cp-rewrite-preview-summary').scrollIntoViewIfNeeded();
	await mobilePage.screenshot({ path: path.join(SCREENSHOT_DIR, 'rewrites-mobile.png') });
	await assertNoPageOverflow(mobilePage, '移动端请求修改页');
	await mobilePage.getByRole('link', { name: 'Flows', exact: true }).click();
	await mobilePage.getByRole('heading', { name: 'Flows', exact: true }).waitFor();
	await mobilePage.getByRole('button', { name: /查看详情/ }).click();
	await mobilePage.getByRole('tab', { name: '请求', exact: true }).click();
	await mobilePage.getByText('请求修改差异', { exact: true }).waitFor();
	await mobilePage.screenshot({ path: path.join(SCREENSHOT_DIR, 'flows-request-diff-mobile.png') });
	await assertNoPageOverflow(mobilePage, '移动端 Flows 差异页');

	check(errors.length === 0, '浏览器控制台或页面出现错误: ' + errors.join(' | '));
	await desktop.close();
	await mobile.close();
	console.log('真实 Chromium 回归通过，截图目录：' + SCREENSHOT_DIR);
} finally {
	await browser.close();
	await new Promise(resolve => server.close(resolve));
}
