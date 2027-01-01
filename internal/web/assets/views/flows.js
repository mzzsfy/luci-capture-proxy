'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

var DEFAULT_LIMIT = 20;
var LIMIT_OPTIONS = [ 10, 20, 50, 100 ];
var PROTOCOL_LABELS = { http1: 'HTTP/1.1', h2: 'HTTP/2', websocket: 'WebSocket' };
var HOST_SOURCE_LABELS = { fake: 'fake 映射', sni: 'TLS SNI', host: 'Host/authority', ip_san: 'IP-SAN' };
var SCOPE_LABELS = { connection: '连接', request: '请求' };
var PHASE_SCOPE_LABELS = { connection: '连接阶段', request: '请求阶段', response: '响应阶段' };
var PHASE_KIND_LABELS = {
	accept: '接受连接', classify: '首包分类', client_tls: '客户端 TLS', connect: '上游建立连接',
	upstream_tls: '上游 TLS', request: '请求发起', response: '响应接收', stream: '双向流', close: '连接关闭'
};
var PHASE_STATUS_LABELS = { success: '成功', failed: '失败', cancelled: '已取消', closed: '已关闭' };
var PHASE_STATUS_TONES = { success: 'ok', failed: 'error', cancelled: 'warn', closed: 'neutral' };
var CONTENT_DIRECTION_LABELS = { client_to_server: '客户端→源站', server_to_client: '源站→客户端' };
var CONTENT_KIND_LABELS = { event: '事件', text: '文本', binary: '二进制', close: '关闭' };
const STATUS_GROUP_SIZE = 100;
const STATUS_LABELS = { none: '无状态码', other: '其他状态码' };
const NS_PER_MS = 1_000_000n;
const FRACTION_DIGITS = 9;
const JSON_DEPTH_LIMIT = 32;
const JSON_DISPLAY_LIMIT = 512 * 1024;
const FOLLOW_SECONDS = 5;
const PRESET_NAME_LIMIT = 40;
const COMPARE_LIMIT = 2;
const DIFF_LINE_LIMIT = 500;
const DIFF_CELL_LIMIT = 120000;
const DIFF_MAX_LINES = 2000;
const DIFF_LINE_CHARS = 2000;
const DIFF_CONTEXT_LINES = 2;
const PAGE_SORTS = [
	{ value: '', label: '最新优先' },
	{ value: 'duration_ms', label: '耗时最长' },
	{ value: 'response_bytes', label: '响应最大' },
	{ value: 'status', label: '状态码降序' }
];
const DETAIL_TABS = [
	{ id: 'overview', label: '概览' },
	{ id: 'request', label: '请求' },
	{ id: 'response', label: '响应' },
	{ id: 'protocol', label: '协议内容' }
];

function defaultFilters() {
	return { device_mac: '', host: '', upstream: '', keyword: '', method: '', protocol: '', status: '', since: '', until: '', limit: DEFAULT_LIMIT };
}

function hasActiveFilters(filters) {
	return [ 'device_mac', 'host', 'upstream', 'keyword', 'method', 'protocol', 'status', 'since', 'until' ]
		.some(key => !!filters[key]);
}

function flowTimeParts(value) {
	const date = new Date(value);
	if (!value || isNaN(date.getTime()) || date.getFullYear() < 2000)
		return { time: '—', date: '' };
	const pad = number => String(number).padStart(2, '0');
	return {
		time: [ pad(date.getHours()), pad(date.getMinutes()), pad(date.getSeconds()) ].join(':'),
		date: [ date.getFullYear(), pad(date.getMonth() + 1), pad(date.getDate()) ].join('/')
	};
}

function rowClickOpensDetail(node, row) {
	for (let current = node; current && current !== row; current = current.parentNode) {
		if (current.nodeType !== 1)
			continue;
		if ([ 'button', 'input', 'select', 'textarea', 'a', 'summary', 'label' ].includes(current.localName))
			return false;
		if (current.classList?.contains('cp-compare-cell'))
			return false;
	}
	return true;
}

function targetInsideClass(target, name) {
	for (let current = target; current; current = current.parentNode) {
		if (current.nodeType === 1 && current.classList?.contains(name))
			return true;
	}
	return false;
}

function closestFlowRow(node) {
	for (let current = node; current; current = current.parentNode) {
		if (current.nodeType === 1 && current.classList?.contains('cp-flow-row'))
			return current;
	}
	return null;
}

function flowRowContainsId(row, id) {
	if (!row || !id)
		return false;
	return (row.getAttribute('data-flow-ids') || row.getAttribute('data-flow-id') || '')
		.split(/\s+/).filter(Boolean).includes(id);
}

function copyAction(text, successMessage, label) {
	return common.button('复制', {
		'class': 'btn cp-detail-copy',
		'aria-label': label || '复制内容',
		title: label || '复制内容'
	}, () => common.copyWithFeedback(text, successMessage));
}

function detailSectionHead(title, actions) {
	return E('div', { 'class': 'cp-detail-section-head' }, [
		E('h4', {}, title),
		actions && actions.length ? E('div', { 'class': 'cp-detail-section-actions' }, actions) : null
	]);
}

const clearingSessions = new WeakMap();
const pollingSessions = new WeakSet();

function loadPresets(key) {
	try {
		const stored = JSON.parse(window.localStorage.getItem(key) ?? '[]');
		const fields = Object.keys(defaultFilters());
		if (Array.isArray(stored) && stored.every(item => item && typeof item.name === 'string' && item.name.trim() &&
			item.name.length <= PRESET_NAME_LIMIT && item.filters && LIMIT_OPTIONS.includes(item.filters.limit) &&
			fields.every(field => field === 'limit' || typeof item.filters[field] === 'string')) &&
			new Set(stored.map(item => item.name)).size === stored.length)
			return stored;
	} catch (_) { /* 不将损坏或读取失败视为可覆盖的空列表。 */ }
	throw new Error('无法读取浏览器内的常用筛选，请检查站点权限和本地数据');
}

// 普通局域网 HTTP 没有 Web Locks。使用同源读写事务互斥，不复制筛选数据。
function withPresetLock(key, commit) {
	if (window.navigator?.locks) return window.navigator.locks.request(key, commit);
	return new Promise((resolve, reject) => {
		const fail = () => reject(new Error('浏览器无法协调多标签页写入，未修改常用筛选'));
		let open;
		try { open = window.indexedDB.open('capture-proxy:coordination', 1); }
		catch (_) { fail(); return; }
		open.onupgradeneeded = () => open.result.createObjectStore('filters');
		open.onerror = fail;
		open.onsuccess = () => {
			const db = open.result;
			try {
				const tx = db.transaction('filters', 'readwrite');
				tx.onabort = fail;
				tx.objectStore('filters').get(key).onsuccess = () => {
					try { commit(); resolve(); }
					catch (err) { reject(err); }
				};
			} catch (_) { fail(); }
			finally { db.close(); }
		};
	});
}

function presetControls(view) {
	const key = 'capture-proxy:flow-filters:' + CP.session.username;
	const summary = E('summary', {});
	const select = common.select([], '', { name: 'saved_filter', 'aria-label': '常用筛选' });
	const name = common.input('', { name: 'preset_name', placeholder: '例如：失败请求', maxlength: PRESET_NAME_LIMIT, 'aria-label': '筛选名称' });
	const save = common.button('保存筛选', {}, () => change(false).catch(common.notifyError));
	const remove = common.button('删除筛选', {}, () => change(true).catch(common.notifyError));
	const apply = common.button('应用筛选', {}, () => common.press(null, () => {
		const items = loadPresets(key);
		const saved = items.find(item => item.name === select.value);
		draw(items, select.value);
		if (!saved)
			throw new Error('该筛选不存在或已删除，已更新列表');
		return view.applyFilters(saved.filters);
	}));
	let writing = false;
	function sync() {
		save.disabled = writing;
		apply.disabled = !select.value;
		remove.disabled = writing || !select.value;
	}
	function draw(items, selected) {
		summary.textContent = `常用筛选（${items.length}）`;
		dom.content(select, [ E('option', { value: '' }, '选择已保存的筛选'),
			...items.map(item => E('option', { value: item.name }, item.name)) ]);
		select.value = items.some(item => item.name === selected) ? selected : '';
		sync();
	}
	function refresh() {
		try { draw(loadPresets(key), select.value); }
		catch (_) { draw([], ''); summary.textContent = '常用筛选（无法读取）'; }
	}
	async function change(deleting) {
		if (writing) return;
		const label = deleting ? select.value : name.value.trim();
		if (!label || label.length > PRESET_NAME_LIMIT)
			throw new Error(`请填写不超过 ${PRESET_NAME_LIMIT} 个字符的筛选名称`);
		const filters = deleting ? null : view.readFilters();
		const matches = item => item.name === label;
		const original = loadPresets(key).find(matches);
		if (deleting && !original) {
			refresh();
			throw new Error('该筛选已删除，已更新列表');
		}
		function commit() {
			if (view.disposed) return;
			const items = loadPresets(key);
			if (JSON.stringify(items.find(matches)) !== JSON.stringify(original)) {
				draw(items, select.value);
				throw new Error('该筛选已在其他标签页变更，请核对后重试');
			}
			const next = items.filter(item => !matches(item));
			if (!deleting) next.push({ name: label, filters });
			try { window.localStorage.setItem(key, JSON.stringify(next)); }
			catch (_) { throw new Error('无法写入浏览器本地存储，请检查站点权限和剩余空间'); }
			draw(next, deleting ? '' : label);
			if (!deleting) common.notify('info', '已在当前浏览器保存筛选');
		}
		writing = true;
		sync();
		try {
			if (original) {
				const confirmed = deleting
					? await view.confirmAction('删除筛选', `删除浏览器内的“${label}”？不会删除会话。`, '删除', true, () => remove.disabled ? select : remove)
					: await view.confirmAction('覆盖筛选', `替换“${label}”的条件？`, '覆盖', false, () => save.disabled ? name : save);
				if (!confirmed) return;
			}
			// 锁只涵盖读取、比对和写回，不跨越用户确认。
			await withPresetLock(key, commit);
		} finally {
			writing = false;
			sync();
		}
	}
	select.addEventListener('change', sync);
	const changed = event => {
		if (event.key !== key && event.key !== null) return;
		const selected = select.value;
		refresh();
		if (selected && !select.value && !writing) common.notify('info', '选中的筛选已删除或无法读取，已更新列表');
	};
	window.addEventListener('storage', changed);
	CP.runtime.onViewReset(() => window.removeEventListener('storage', changed));
	refresh();
	return E('details', { 'class': 'cp-flow-more cp-presets' }, [
		summary, E('div', { 'class': 'cp-actions' }, [ select, apply, remove ]),
		E('div', { 'class': 'cp-actions' }, [ name, save ]),
		E('p', { 'class': 'cp-muted' }, '保存当前表单，包括关键字和时间范围。仅以明文保存在本浏览器，退出后仍保留，请勿在共用设备上保存敏感条件。')
	]);
}

function statusGroup(status) {
	if (!status)
		return 'none';
	const group = Math.floor(status / STATUS_GROUP_SIZE);
	return group >= 1 && group <= 5 ? group + 'xx' : 'other';
}

function pageStats(flows) {
	const stats = { count: flows.length, failed: 0, request_bytes: 0, response_bytes: 0, mean_ms: null, p95_ms: null, statuses: {} };
	const times = [];
	for (const flow of flows) {
		const label = statusGroup(flow.status);
		stats.statuses[label] = (stats.statuses[label] || 0) + 1;
		if (flow.error || label === '4xx' || label === '5xx')
			stats.failed++;
		stats.request_bytes += flow.request_bytes || 0;
		stats.response_bytes += flow.response_bytes || 0;
		if (Number.isFinite(flow.duration_ms) && flow.duration_ms >= 0)
			times.push(flow.duration_ms);
	}
	if (times.length) {
		times.sort((a, b) => a - b);
		stats.mean_ms = Math.round(times.reduce((sum, value) => sum + value, 0) * 10 / times.length) / 10;
		stats.p95_ms = times[Math.ceil(times.length * 0.95) - 1];
	}
	return stats;
}

function statsPanel(stats, all = false) {
	const duration = value => value == null ? '—' : value + ' ms';
	const cells = [
		[ all ? '全部匹配' : '本页请求', stats.count ], [ '失败', stats.failed ],
		[ '平均耗时', duration(stats.mean_ms) ],
		all ? [ '最长耗时', duration(stats.max_ms) ] : [ 'P95 耗时', duration(stats.p95_ms) ],
		[ '请求字节', common.formatBytes(stats.request_bytes) ], [ '响应字节', common.formatBytes(stats.response_bytes) ]
	];
	return E('div', { 'class': 'cp-flow-summary', role: 'status' }, [
		E('dl', {}, cells.map(([ label, value ]) => E('div', {}, [ E('dt', {}, label), E('dd', {}, value) ]))),
		E('div', { 'class': 'cp-flow-distribution' }, Object.keys(stats.statuses).sort().map(key =>
			E('span', {}, (STATUS_LABELS[key] || key) + ' · ' + stats.statuses[key])))
	]);
}

// RFC 3339 的秒内小数单独保留，先计算间隔再转换为毫秒。
function timestampNS(value) {
	const match = /^(.*T\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/.exec(value);
	if (!match || (match[2] || '').length > FRACTION_DIGITS)
		return null;
	const ms = Date.parse(match[1] + match[3]);
	if (!Number.isFinite(ms))
		return null;
	return BigInt(ms) * NS_PER_MS + BigInt((match[2] || '').padEnd(FRACTION_DIGITS, '0'));
}

function waterfall(flows) {
	const intervals = flows.map(flow => ({ flow, start: timestampNS(flow.started_at), end: timestampNS(flow.completed_at) }))
		.filter(item => item.start !== null && item.end !== null && item.end >= item.start)
		.sort((a, b) => Number(a.start - b.start));
	if (!intervals.length)
		return null;
	const origin = intervals[0].start;
	const span = intervals.reduce((latest, item) => item.end > latest ? item.end : latest, origin) - origin;
	const percent = value => (span ? Number(value) / Number(span) * 100 : 0) + '%';
	const ms = value => Number(value) / Number(NS_PER_MS);
	return E('details', { 'class': 'cp-waterfall' }, [
		E('summary', {}, `本页瀑布图 · ${intervals.length} 条 · 跨度 ${ms(span)} ms`),
		E('p', { 'class': 'cp-muted' }, '按开始时间排列。横条表示已记录的起止区间，不区分网络阶段。'),
		E('ol', {}, intervals.map(({ flow, start, end }) => {
			const label = [ flow.method, flow.host, flow.path ].filter(Boolean).join(' ');
			return E('li', {}, [
				E('span', { title: label }, label),
				E('span', {}, `+${ms(start - origin)} ms`),
				E('div', { 'class': 'cp-interval-track', 'aria-hidden': 'true' }, [
					E('div', { 'class': 'cp-interval', style: { left: percent(start - origin), width: percent(end - start) } })
				]),
				E('span', {}, `${ms(end - start)} ms`)
			]);
		}))
	]);
}

function deviceLabel(config, mac) {
	var devices = (config && config.devices) || [];
	var target = String(mac || '').toLowerCase();
	for (var i = 0; i < devices.length; i++) {
		if (String(devices[i].mac || '').toLowerCase() === target)
			return devices[i].name ? devices[i].name + '（' + mac + '）' : mac;
	}
	return mac || '—';
}

function deviceShortLabel(config, mac) {
	var devices = (config && config.devices) || [];
	var target = String(mac || '').toLowerCase();
	for (var i = 0; i < devices.length; i++) {
		if (String(devices[i].mac || '').toLowerCase() === target)
			return devices[i].name || mac;
	}
	return mac || '—';
}

function headerText(headers) {
	if (!headers)
		return '（无）';
	var lines = [];
	Object.keys(headers).sort().forEach(function(name) {
		var values = headers[name];
		if (!Array.isArray(values))
			values = [ values ];
		values.forEach(function(value) {
			lines.push(name + ': ' + value);
		});
	});
	return lines.length ? lines.join('\n') : '（无）';
}

function parseLocalDate(text, label) {
	const parts = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d)(?:\.\d{1,3})?)?$/.exec(text);
	const date = new Date(text);
	const local = [ date.getFullYear(), date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes(), date.getSeconds() ];
	if (!parts || !local[0] || date.getUTCFullYear() < 1 || date.getUTCFullYear() > 9999 ||
		local.some((n, i) => n !== Number(parts[i + 1] || 0)))
		throw new Error(label + '格式非法或本地时间不存在');
	return date;
}

function validateFilters(filters) {
	if (filters.status && !/^(?:failed|error|[1-5](?:xx|\d\d))$/i.test(filters.status))
		throw new Error('状态应为 100–599、1xx–5xx、error 或 failed');
	if (filters.protocol && !Object.hasOwn(PROTOCOL_LABELS, filters.protocol))
		throw new Error('协议无效，请重新选择');
	if (filters.device_mac) common.validateMAC(filters.device_mac);
	if (filters.host) {
		const host = filters.host.replace(/\.$/, '');
		try {
			if (!host || /[\s/\\*\[\]@?#%]/.test(host)) throw new Error();
			if (host.includes(':')) new URL('http://[' + host + ']/');
			else {
				// 末尾附加非数字标签，避免浏览器把纯数字域名按 IPv4 改写。
				const ascii = new URL('http://' + host + '.invalid/').hostname.slice(0, -'.invalid'.length);
				if (ascii.length > 253 || ascii.split('.').some(part =>
					!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part) || !validIDNALabel(part)))
					throw new Error();
			}
		} catch (_) { throw new Error('Host 应为精确域名或 IP，不能包含通配符、端口或路径'); }
	}
	const start = filters.since && parseLocalDate(filters.since, '起始时间');
	const end = filters.until && parseLocalDate(filters.until, '结束时间');
	if (start && end && start > end) throw new Error('起始时间不能晚于结束时间');
	return filters;
}

// 浏览器已按 UTS46 转成 ACE，解码后再检查保留位与基本可显示字符。
function validIDNALabel(label) {
	let decoded = label;
	if (label.startsWith('xn--')) {
		try { decoded = decodePunycode(label.slice(4)); }
		catch (_) { return false; }
		if (!decoded || /[\p{Cc}\p{Cs}\p{Cn}\p{Co}\s/\\*\[\]@?#%]/u.test(decoded) ||
			/[\p{Cf}]/u.test(decoded.replace(/[\u200c\u200d]/gu, ''))) return false;
	}
	const chars = Array.from(decoded);
	return !(chars[2] === '-' && chars[3] === '-');
}

function decodePunycode(input) {
	const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
	const delimiter = input.lastIndexOf('-');
	const basic = delimiter < 0 ? 0 : delimiter;
	let position = delimiter < 0 ? 0 : delimiter + 1;
	const output = [];
	for (let index = 0; index < basic; index++) {
		const code = input.charCodeAt(index);
		if (code >= 0x80) throw new Error();
		output.push(code);
	}
	let n = 0x80, i = 0, bias = 72;
	const digit = code => code >= 48 && code <= 57 ? code - 22 :
		code >= 97 && code <= 122 ? code - 97 :
		code >= 65 && code <= 90 ? code - 65 : -1;
	while (position < input.length) {
		const previous = i;
		let weight = 1;
		for (let k = base; ; k += base) {
			if (position >= input.length) throw new Error();
			const value = digit(input.charCodeAt(position++));
			if (value < 0 || value > Math.floor((0x7fffffff - i) / weight)) throw new Error();
			i += value * weight;
			const threshold = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
			if (value < threshold) break;
			if (weight > Math.floor(0x7fffffff / (base - threshold))) throw new Error();
			weight *= base - threshold;
		}
		const count = output.length + 1;
		let delta = previous === 0 ? Math.floor(i / damp) : Math.floor((i - previous) / 2);
		delta += Math.floor(delta / count);
		let k = 0;
		while (delta > Math.floor((base - tMin) * tMax / 2)) {
			delta = Math.floor(delta / (base - tMin));
			k += base;
		}
		bias = k + Math.floor((base - tMin + 1) * delta / (delta + skew));
		if (Math.floor(i / count) > 0x7fffffff - n) throw new Error();
		n += Math.floor(i / count);
		i %= count;
		output.splice(i++, 0, n);
	}
	return String.fromCodePoint(...output);
}

function flowRows(result) {
	const numbers = ['status', 'duration_ms', 'request_bytes', 'response_bytes'];
	const strings = ['device_mac', 'host', 'host_source', 'protocol', 'method', 'path', 'upstream', 'upstream_kind', 'started_at', 'completed_at', 'error', 'connection_id', 'scope'];
	if (!Array.isArray(result?.flows) || result.flows.some(row => !row || typeof row.id !== 'string' || !row.id ||
		numbers.some(key => row[key] != null && !Number.isInteger(row[key])) ||
		strings.some(key => row[key] != null && typeof row[key] !== 'string')))
		throw new Error('list_flows 响应缺少有效的会话列表');
	return result.flows;
}

function groupFlowEntries(flows) {
	const entries = [];
	const byConnection = new Map();
	for (const flow of flows) {
		const connectionId = flow.connection_id || '';
		if (!connectionId) {
			entries.push({ connectionId: '', primary: flow, flows: [flow] });
			continue;
		}
		let entry = byConnection.get(connectionId);
		if (!entry) {
			entry = { connectionId, primary: flow, flows: [] };
			byConnection.set(connectionId, entry);
			entries.push(entry);
		}
		entry.flows.push(flow);
		if (entry.primary.scope === 'connection' && flow.scope !== 'connection')
			entry.primary = flow;
	}
	return entries;
}

function phaseStatusTone(status) {
	return PHASE_STATUS_TONES[status] || 'neutral';
}

function connectionRequestsNode(connection, currentId, openRequest) {
	const requests = connection?.requests || [];
	const nodes = [];
	if (connection?.requests_truncated) {
		const total = Number.isInteger(connection.request_count) ? connection.request_count : requests.length;
		nodes.push(E('p', { 'class': 'cp-muted cp-connection-truncated' }, requests.length
			? '请求较多，仅显示最近的 ' + requests.length + ' 条（共 ' + total + ' 条）。'
			: '请求摘要超过详情展示上限（共 ' + total + ' 条）。'));
	}
	if (!requests.length)
		return nodes.concat(connection?.requests_truncated ? [] : E('div', {
			'class': 'cp-connection-requests cp-connection-requests-empty'
		}, [
			E('p', { 'class': 'cp-muted' }, '该连接没有形成完整的 HTTP 请求。')
		]));
	return nodes.concat(E('ul', { 'class': 'cp-connection-requests' }, requests.map(function(request, index) {
		const label = (request.method || '—') + ' ' + (request.host || '—') + (request.path || '');
		const current = request.id === currentId;
		return E('li', { 'class': 'cp-connection-request' + (current ? ' cp-connection-request-active' : '') }, [
			openRequest
				? common.button(label, { 'class': 'btn cp-connection-request-link', 'aria-current': current ? 'true' : null }, function() { openRequest(request.id); })
				: E('span', { 'class': 'cp-code' }, label),
			E('span', { 'class': 'cp-muted' }, '# ' + (index + 1) + ' · ' + (request.status ? request.status : '—') + ' · ' + (request.duration_ms == null ? '—' : request.duration_ms + ' ms'))
		]);
	})));
}

function phaseDetailsNode(phase) {
	const parts = [];
	if (phase.method || phase.path)
		parts.push([ phase.method || '—', phase.host || '', phase.path || '' ].join(' '));
	else if (phase.host)
		parts.push(phase.host);
	if (phase.status_code)
		parts.push('状态码 ' + phase.status_code);
	if (phase.upstream)
		parts.push('上游 ' + phase.upstream);
	if (phase.request_bytes || phase.response_bytes)
		parts.push('↑ ' + common.formatBytes(phase.request_bytes || 0) + ' ↓ ' + common.formatBytes(phase.response_bytes || 0));
	if (!parts.length)
		return null;
	return E('div', { 'class': 'cp-phase-meta' }, parts.join(' · '));
}

function phaseTimelineNode(connection) {
	const phases = Array.isArray(connection?.phases) ? connection.phases.slice() : [];
	phases.sort(function(left, right) { return (left.sequence || 0) - (right.sequence || 0); });
	const nodes = [];
	if (connection.phases_truncated) {
		const total = Number.isInteger(connection.phase_count) ? connection.phase_count : phases.length;
		nodes.push(E('p', { 'class': 'cp-muted cp-connection-truncated' }, phases.length
			? '阶段较多，仅显示最近的 ' + phases.length + ' 项（共 ' + total + ' 项）。'
			: '阶段超过详情展示上限（共 ' + total + ' 项）。'));
	}
	if (!phases.length) {
		if (!connection.phases_truncated)
			nodes.push(E('p', { 'class': 'cp-muted' }, '尚未记录到阶段。'));
		return nodes;
	}
	nodes.push(E('ol', { 'class': 'cp-phase-timeline', 'aria-label': '连接生命周期阶段' }, phases.map(function(phase) {
		return E('li', { 'class': 'cp-phase-item cp-phase-' + (phase.status || 'unknown') }, [
			E('div', { 'class': 'cp-phase-head' }, [
				E('span', { 'class': 'cp-phase-sequence' }, '#' + (phase.sequence ?? '—')),
				E('strong', {}, PHASE_KIND_LABELS[phase.kind] || phase.kind || '阶段'),
				common.badge(PHASE_STATUS_LABELS[phase.status] || phase.status || '未知', phaseStatusTone(phase.status)),
				E('span', { 'class': 'cp-phase-scope' }, PHASE_SCOPE_LABELS[phase.scope] || phase.scope || '—'),
				E('span', { 'class': 'cp-phase-duration' }, phase.duration_ms == null ? '—' : phase.duration_ms + ' ms')
			]),
			phaseDetailsNode(phase),
			phase.error ? E('p', { 'class': 'cp-phase-error' }, phase.error) : null
		]);
	})));
	return nodes;
}

function validStats(stats) {
	const nonnegative = n => Number.isInteger(n) && n >= 0;
	if (!stats || ![stats.count, stats.failed, stats.request_bytes, stats.response_bytes].every(nonnegative) ||
		stats.failed > stats.count || !stats.statuses || typeof stats.statuses !== 'object' || Array.isArray(stats.statuses))
		return false;
	const groups = Object.entries(stats.statuses);
	return groups.every(([group, n]) => /^(?:[1-5]xx|none|other)$/.test(group) && nonnegative(n)) &&
		groups.reduce((sum, [, n]) => sum + n, 0) === stats.count &&
		((stats.mean_ms === null && stats.max_ms === null) ||
			(nonnegative(stats.max_ms) && Number.isFinite(stats.mean_ms) && stats.mean_ms >= 0 && stats.mean_ms <= stats.max_ms));
}

function buildFlowQuery(filters, offset) {
	const query = offset === undefined ? {} : { offset, limit: filters.limit };
	for (const key of [ 'device_mac', 'host', 'upstream', 'method', 'protocol', 'status', 'keyword' ]) {
		if (filters[key])
			query[key] = filters[key];
	}
	if (filters.since)
		query.since = parseLocalDate(filters.since, '起始时间').toISOString();
	if (filters.until)
		query.until = parseLocalDate(filters.until, '结束时间').toISOString();
	return query;
}

// 只调整字符串外的空白，避免数值舍入、重复键丢失和键顺序变化。
function formatJSONSample(text) {
	if (!/^\s*[\[{]/.test(text))
		return null;
	try {
		JSON.parse(text);
	} catch (_) {
		return null;
	}
	let output = '';
	let depth = 0;
	let quoted = false;
	const newline = () => '\n' + '  '.repeat(depth);
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (quoted) {
			output += c;
			if (c === '\\')
				output += text[++i];
			else if (c === '"')
				quoted = false;
		} else if (c === '{' || c === '[') {
			if (++depth > JSON_DEPTH_LIMIT)
				return null;
			output += c + newline();
		} else if (c === '}' || c === ']') {
			depth--;
			output += newline() + c;
		} else if (c === ',') {
			output += c + newline();
		} else if (c === ':') {
			output += ': ';
		} else if (!/\s/.test(c)) {
			quoted = c === '"';
			output += c;
		}
		if (output.length > JSON_DISPLAY_LIMIT)
			return null;
	}
	return output;
}

function sampleBlock(title, value) {
	var decoded = common.decodeBodySample(value);
	if (decoded.kind === 'empty')
		return E('div', { 'class': 'cp-detail-section' }, [
			detailSectionHead(title),
			E('p', { 'class': 'cp-muted' }, [ '（无采样）' ])
		]);

	if (decoded.kind === 'base64') {
		return E('div', { 'class': 'cp-detail-section' }, [
			detailSectionHead(title, [
				copyAction(decoded.text, '已复制' + title, '复制' + title + '（base64）')
			]),
			E('p', { 'class': 'cp-muted' }, [ '无法按 UTF-8 解码为文本，显示 base64 原文（' + decoded.bytes + ' 字节）。' ]),
			E('pre', { 'class': 'cp-pre' }, [ decoded.text ])
		]);
	}

	const pre = E('pre', { 'class': 'cp-pre' }, decoded.text);
	const pretty = formatJSONSample(decoded.text);
	const toggle = pretty && common.button('格式化 JSON', { 'class': 'btn', 'aria-pressed': 'false' }, function(ev) {
		const button = ev.currentTarget;
		const showPretty = button.getAttribute('aria-pressed') !== 'true';
		pre.textContent = showPretty ? pretty : decoded.text;
		button.textContent = showPretty ? '查看原文' : '格式化 JSON';
		button.setAttribute('aria-pressed', String(showPretty));
	});
	const copy = copyAction(decoded.text, '已复制' + title, '复制' + title + '原文');
	return E('div', { 'class': 'cp-detail-section' }, [
		detailSectionHead(title, [ toggle, copy ].filter(Boolean)),
		E('p', { 'class': 'cp-muted' }, [ 'UTF-8 文本样本（' + decoded.bytes + ' 字节）。' ]),
		pre
	]);
}

function comparisonBytes(value) {
	const exact = Number(value) || 0;
	const formatted = common.formatBytes(exact);
	return formatted === exact + ' B' ? formatted : formatted + '（' + exact + ' B）';
}

function upstreamLabel(flow) {
	if (flow.upstream_kind === 'direct') return '直连';
	if (!flow.upstream) return '—';
	if (!flow.upstream_kind) return flow.upstream + '（未记录出站类型）';
	return '代理：' + flow.upstream;
}

function infoDiff(a, b, config) {
	const section = diffSection('基本信息', '', '');
	const rows = [
		[ '设备', 'device_mac', mac => deviceLabel(config, mac) ],
		[ '协议', 'protocol', value => PROTOCOL_LABELS[value] || value ],
		[ 'Host 来源', 'host_source', value => HOST_SOURCE_LABELS[value] || value ],
		[ 'Host', 'host' ], [ '方法', 'method' ], [ '路径', 'path' ], [ '状态', 'status' ],
		[ '耗时', 'duration_ms', value => value == null ? '—' : value + ' ms' ],
		[ '请求字节', 'request_bytes', comparisonBytes ], [ '响应字节', 'response_bytes', comparisonBytes ],
		[ '上游', 'upstream', (_, flow) => upstreamLabel(flow) ],
		[ '路由', 'route_id' ], [ '错误', 'error' ]
	];
	for (const [label, key, format] of rows) {
		const same = a[key] === b[key] && (key !== 'upstream' || a.upstream_kind === b.upstream_kind);
		const display = flow => String((format ? format(flow[key], flow) : flow[key]) ?? '—') || '—';
		const before = display(a), after = display(b);
		if (same) {
			section.ops.push({ type: 'same', text: label + ': ' + before });
			continue;
		}
		const line = (flow, text) => label + ': ' + text + (before === after ? `（原值：${JSON.stringify(flow[key])}）` : '');
		section.ops.push({ type: 'del', text: line(a, before) }, { type: 'add', text: line(b, after) });
		section.removed++;
		section.added++;
	}
	section.different = section.added > 0;
	if (!section.different) section.beforeText = section.ops.map(op => op.text).join('\n');
	return section;
}

function sampleLabel(sample) {
	if (sample.kind === 'empty')
		return '无采样';
	if (sample.kind === 'base64')
		return '二进制 · base64';
	return sample.bom ? 'UTF-8 文本 · 带 BOM' : 'UTF-8 文本';
}

function sampleDiff(title, leftValue, rightValue) {
	const left = common.decodeBodySample(leftValue);
	const right = common.decodeBodySample(rightValue);
	if (left.kind !== right.kind) {
		const labeled = sample => `【${sampleLabel(sample)}】` + (sample.text ? '\n' + sample.text : '');
		return diffSection(title, labeled(left), labeled(right));
	}
	if (left.kind === 'empty')
		return diffSection(title, '（无采样）', '（无采样）');
	if (left.kind === 'base64')
		return diffSection(title, left.text, right.text, [ '二进制样本按 base64 文本比较。' ]);
	const prettyLeft = formatJSONSample(left.text);
	const prettyRight = left.text === right.text ? prettyLeft : formatJSONSample(right.text);
	const label = (sample, text) => left.bom !== right.bom ? `【${sampleLabel(sample)}】\n${text}` : text;
	const compare = (before, after, note) => diffSection(title, label(left, before), label(right, after), note && [note]);
	if (prettyLeft === null || prettyRight === null)
		return compare(left.text, right.text);
	if (prettyLeft !== prettyRight || left.text === right.text)
		return compare(prettyLeft, prettyRight, '有效 JSON 样本已缩进后比较。');
	const section = compare(left.text, right.text, 'JSON 格式化后无差异，按原文比较空白变化。');
	section.formatOnly = left.bom === right.bom;
	return section;
}

function diffOperations(beforeText, afterText) {
	const left = beforeText.split(/\r?\n/);
	const right = afterText.split(/\r?\n/);
	let prefix = 0;
	while (prefix < left.length && prefix < right.length && left[prefix] === right[prefix])
		prefix++;
	let suffix = 0;
	while (suffix < left.length - prefix && suffix < right.length - prefix &&
		left[left.length - 1 - suffix] === right[right.length - 1 - suffix])
		suffix++;
	const a = left.slice(prefix, left.length - suffix);
	const b = right.slice(prefix, right.length - suffix);
	let middle;
	let fallback = false;
	if (a.length * b.length > DIFF_CELL_LIMIT || a.length + b.length > DIFF_MAX_LINES) {
		middle = a.map(text => ({ type: 'del', text })).concat(b.map(text => ({ type: 'add', text })));
		fallback = a.length > 0 && b.length > 0;
	} else {
		const table = Array.from({ length: a.length + 1 }, () => new Uint32Array(b.length + 1));
		for (let i = a.length - 1; i >= 0; i--) {
			for (let j = b.length - 1; j >= 0; j--)
				table[i][j] = a[i] === b[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
		}
		middle = [];
		let i = 0;
		let j = 0;
		while (i < a.length && j < b.length) {
			if (a[i] === b[j]) {
				middle.push({ type: 'same', text: a[i] });
				i++;
				j++;
			} else if (table[i + 1][j] >= table[i][j + 1]) {
				middle.push({ type: 'del', text: a[i++] });
			} else {
				middle.push({ type: 'add', text: b[j++] });
			}
		}
		while (i < a.length)
			middle.push({ type: 'del', text: a[i++] });
		while (j < b.length)
			middle.push({ type: 'add', text: b[j++] });
	}
	const ops = left.slice(0, prefix).map(text => ({ type: 'same', text }))
		.concat(middle)
		.concat(left.slice(left.length - suffix).map(text => ({ type: 'same', text })));
	return { ops, fallback };
}

function diffSection(title, beforeText, afterText, notes) {
	const different = beforeText !== afterText;
	const section = { title, beforeText, afterText, different, ops: [], added: 0, removed: 0, notes: (notes || []).slice() };
	if (!different)
		return section;
	const result = diffOperations(beforeText, afterText);
	section.ops = result.ops;
	for (const op of result.ops) {
		if (op.type === 'del')
			section.removed++;
		else if (op.type === 'add')
			section.added++;
	}
	if (result.fallback)
		section.notes.push('内容行数较多，未逐行对齐，按整段展示。');
	if (section.added === 0 && section.removed === 0)
		section.notes.push('仅换行符不同。');
	return section;
}

function diffSectionSummary(section) {
	if (!section.different)
		return '相同';
	if (section.formatOnly)
		return 'JSON 格式化后无差异，原文不同';
	if (section.added === 0 && section.removed === 0)
		return '仅换行符不同';
	return '+' + section.added + ' / -' + section.removed;
}

function contextDiffOps(ops) {
	const keep = new Array(ops.length).fill(false);
	for (let i = 0; i < ops.length; i++) {
		if (ops[i].type === 'same')
			continue;
		for (let j = Math.max(0, i - DIFF_CONTEXT_LINES); j <= Math.min(ops.length - 1, i + DIFF_CONTEXT_LINES); j++)
			keep[j] = true;
	}
	const out = [];
	let gap = false;
	for (let i = 0; i < ops.length; i++) {
		if (!keep[i]) {
			gap = true;
			continue;
		}
		if (gap && out.length)
			out.push({ type: 'gap', text: '（中间行未显示）' });
		gap = false;
		out.push(ops[i]);
	}
	return out;
}

// 先分给增删两侧各一半，未用完的额度让给另一侧。
function limitedChanges(section) {
	const half = Math.floor(DIFF_LINE_LIMIT / 2);
	const removed = Math.min(section.removed, Math.max(half, DIFF_LINE_LIMIT - section.added));
	const remaining = { del: removed, add: DIFF_LINE_LIMIT - removed };
	return section.ops.filter(op => {
		if (!remaining[op.type])
			return false;
		remaining[op.type]--;
		return true;
	});
}

// 字典序相邻的异侧行具有最长公共前缀。只排序可能截断的替换段，不改变展示顺序。
function alignLongLines(ops) {
	const group = [];
	function scan() {
		let add, del;
		for (const op of group) {
			const other = op.type === 'add' ? del : add;
			if (op.type === 'add') add = op;
			else del = op;
			if (!other || op.text.length <= DIFF_LINE_CHARS) continue;
			let first = 0;
			while (first < op.text.length && op.text[first] === other.text[first]) first++;
			op.first = Math.max(op.first || 0, first);
		}
	}
	for (let i = 0; i <= ops.length; i++) {
		const op = ops[i];
		if (op && op.type !== 'same') {
			if (op.text.length >= DIFF_LINE_CHARS / 4) group.push(op);
			continue;
		}
		if (group.length > 1 && group.some(line => line.text.length > DIFF_LINE_CHARS)) {
			group.sort((a, b) => a.text < b.text ? -1 : a.text > b.text ? 1 : 0);
			scan();
			group.reverse();
			scan();
		}
		group.length = 0;
	}
}

function diffLinePreview({ text, first }) {
	if (text.length <= DIFF_LINE_CHARS) return text;
	const part = (start, end) => {
		if (/[\uDC00-\uDFFF]/.test(text[start])) start++;
		if (/[\uD800-\uDBFF]/.test(text[end - 1])) end--;
		return text.slice(start, end);
	};
	const edge = Math.floor(DIFF_LINE_CHARS / 4);
	const start = Math.max(edge, Math.min(text.length - 3 * edge, (first ?? 0) - edge));
	const last = text.length - edge;
	const end = start + 2 * edge;
	// 相邻窗口先合并，避免同一个字符的两个代理项各被裁去一半。
	const segments = start === edge ? [part(0, end), part(last, text.length)] :
		end === last ? [part(0, edge), part(start, text.length)] :
		[part(0, edge), part(start, end), part(last, text.length)];
	return segments.join(' … ') + ` …（本行已截断）[原长 ${text.length} 个 UTF-16 单元]`;
}

function diffSectionNode(section) {
	const details = E('details', { 'class': 'cp-diff-section', open: section.different ? 'open' : null });
	details.appendChild(E('summary', {}, section.title + ' · ' + diffSectionSummary(section)));
	section.notes.forEach(note => details.appendChild(E('p', { 'class': 'cp-muted' }, note)));
	if (!section.different) {
		details.appendChild(E('pre', { 'class': 'cp-diff-same' }, section.beforeText));
		return details;
	}
	let ops = section.ops;
	alignLongLines(ops);
	if (ops.length > DIFF_LINE_LIMIT) {
		ops = contextDiffOps(ops);
		details.appendChild(E('p', { 'class': 'cp-muted' }, '行数较多，仅展示差异附近的内容。'));
	}
	if (ops.length > DIFF_LINE_LIMIT) {
		ops = limitedChanges(section);
		details.appendChild(E('p', { 'class': 'cp-muted' }, `内容较多，省略上下文，仅展示最多 ${DIFF_LINE_LIMIT} 行增删内容。`));
	}
	const lines = E('div', { 'class': 'cp-diff-lines' });
	ops.forEach(function(op) {
		const prefix = op.type === 'del' ? '- ' : op.type === 'add' ? '+ ' : op.type === 'gap' ? '… ' : '  ';
		lines.appendChild(E('div', { 'class': 'cp-diff-line cp-diff-' + op.type }, prefix + diffLinePreview(op)));
	});
	details.appendChild(lines);
	return details;
}

function comparisonLegend(label, flow) {
	const result = [
		(flow.method || '—') + ' ' + (flow.host || '—') + (flow.path || ''),
		flow.status ? String(flow.status) : '—',
		flow.duration_ms == null ? '—' : flow.duration_ms + ' ms'
	].join(' · ');
	return E('div', {}, [
		E('strong', {}, label), ' ',
		E('span', { 'class': 'cp-code' }, flow.id || '—'), ' · ',
		common.formatTime(flow.started_at), ' · ', result
	]);
}

function comparisonContent(a, b, config) {
	const sections = [
		infoDiff(a, b, config),
		diffSection('请求头', headerText(a.request_headers), headerText(b.request_headers)),
		diffSection('响应头', headerText(a.response_headers), headerText(b.response_headers)),
		sampleDiff('请求正文样本', a.request_body_sample, b.request_body_sample),
		sampleDiff('响应正文样本', a.response_body_sample, b.response_body_sample)
	];
	const changed = sections.filter(section => section.different);
	return [
		E('div', { 'class': 'cp-compare-legend' }, [ comparisonLegend('A', a), comparisonLegend('B', b) ]),
		E('p', { 'class': changed.length ? 'cp-compare-summary' : 'cp-muted' },
			changed.length ? '差异区域：' + changed.map(section => section.title + '（' + diffSectionSummary(section) + '）').join('、')
				: '未发现差异（仅比较已保存的基本信息、头部和正文样本）。'),
		...sections.map(diffSectionNode),
		E('p', { 'class': 'cp-muted cp-compare-note' }, '对比范围：已保存的基本信息、请求/响应头与正文样本。− 为 A，+ 为 B。包含耗时，不比较协议内容、ID、开始或完成时间。')
	];
}

function protocolPluginLabel(status, pluginID) {
	var plugins = (status && status.protocol_plugins) || [];
	for (var i = 0; i < plugins.length; i++) {
		if (plugins[i].id === pluginID)
			return plugins[i].name || pluginID || '未知插件';
	}
	return pluginID || '未知插件';
}

function contentAttributeText(attributes) {
	if (!attributes)
		return '';
	return Object.keys(attributes).sort().map(function(key) {
		return key + '=' + attributes[key];
	}).join(' · ');
}

function contentDataBlock(record) {
	var originalBytes = Number(record.data_bytes) || 0;
	var decoded = common.decodeBodySample(record.data);
	if (decoded.kind === 'empty') {
		if (originalBytes > 0)
			return [ E('p', { 'class': 'cp-muted' }, [ '未保留可显示内容（原始 ' + common.formatBytes(originalBytes) + '）。' ]) ];
		return [ E('p', { 'class': 'cp-muted' }, [ '（空内容）' ]) ];
	}
	var stored = common.formatBytes(decoded.bytes);
	var sizeText = '已保留 ' + stored + (originalBytes > decoded.bytes ? '，原始 ' + common.formatBytes(originalBytes) : '');
	if (record.text !== true || decoded.kind === 'base64') {
		var note = record.text === true ? '内容不是合法 UTF-8 文本，显示 base64。' : '非文本内容，显示 base64。';
		return [
			E('p', { 'class': 'cp-muted' }, [ note + ' ' + sizeText + '。' ]),
			E('pre', { 'class': 'cp-pre' }, [ record.data ])
		];
	}
	return [
		E('p', { 'class': 'cp-muted' }, [ 'UTF-8 内容，' + sizeText + '。' ]),
		E('pre', { 'class': 'cp-pre' }, [ decoded.text ])
	];
}

function protocolContentBlock(status, contentResult) {
	var nodes = [ E('h4', {}, '协议内容') ];
	if (contentResult && contentResult.error) {
		nodes.push(E('p', { 'class': 'cp-warn' }, [ '读取协议内容失败：' + contentResult.error.message ]));
		return nodes;
	}
	var records = (contentResult && contentResult.protocol_content) || [];
	if (contentResult && contentResult.protocol_content_truncated)
		nodes.push(E('p', { 'class': 'cp-warn' }, [ '协议内容不完整：可能因采样预算、记录上限或插件异常被省略。' ]));
	if (!records.length) {
		nodes.push(E('p', { 'class': 'cp-muted' }, [ '（无协议内容；需要对应协议插件已编译且正文采样上限大于 0。）' ]));
		return nodes;
	}
	records.forEach(function(record) {
		var title = [
			CONTENT_DIRECTION_LABELS[record.direction] || record.direction || '未知方向',
			CONTENT_KIND_LABELS[record.kind] || record.kind || '未知内容',
			protocolPluginLabel(status, record.plugin)
		].join(' · ');
		var decoded = common.decodeBodySample(record.data);
		var copy = decoded.kind === 'empty'
			? null
			: copyAction(
				(decoded.kind === 'base64' || record.text !== true) ? record.data : decoded.text,
				'已复制协议内容',
				'复制协议内容：' + title
			);
		var parts = [ E('div', { 'class': 'cp-protocol-head' }, [ E('h5', {}, [ title ]), copy ]) ];
		var attributeText = contentAttributeText(record.attributes);
		if (attributeText)
			parts.push(E('p', { 'class': 'cp-muted' }, [ '属性：' + attributeText ]));
		parts.push(E('p', { 'class': 'cp-muted' }, [
			'原始数据 ' + common.formatBytes(Number(record.data_bytes) || 0) + (record.truncated ? '（已截断）' : '') + '。'
		]));
		nodes.push(E('div', { 'class': 'cp-protocol-content' }, parts.concat(contentDataBlock(record))));
	});
	return nodes;
}

function detailHeadersBlock(title, headers, copyLabel) {
	const text = headerText(headers);
	return E('div', { 'class': 'cp-detail-section' }, [
		detailSectionHead(title, [
			copyAction(text, '已复制' + title, copyLabel)
		]),
		E('pre', { 'class': 'cp-pre' }, [ text ])
	]);
}

function detailRequestPanel(flow) {
	if (flow.scope === 'connection') {
		return [
			E('p', { 'class': 'cp-muted' }, '该连接没有形成完整的 HTTP 请求，请求阶段与错误见概览中的生命周期时间线。')
		];
	}
	const rewrite = flow.request_rewrite;
	const original = rewrite && rewrite.original;
	const nodes = [];
	if (rewrite && original) {
		const beforeLine = 'Host: ' + (original.host || '—') + '\n' + (original.method || '—') + ' ' + (original.path || '—');
		const afterLine = 'Host: ' + (flow.host || '—') + '\n' + (flow.method || '—') + ' ' + (flow.path || '—');
		nodes.push(E('div', { 'class': 'cp-detail-section cp-rewrite-diff' }, [
			detailSectionHead('请求修改差异'),
			E('p', { 'class': 'cp-muted' }, '差异基于实际转发请求与修改前快照；正文差异仅使用采样内容，可能已截断。'),
			diffSectionNode(diffSection('请求行', beforeLine, afterLine)),
			diffSectionNode(diffSection('请求头', headerText(original.request_headers), headerText(flow.request_headers))),
			rewrite.body_modified
				? diffSectionNode(sampleDiff('请求正文', original.request_body_sample, flow.request_body_sample))
				: E('p', { 'class': 'cp-muted' }, '请求正文未修改。')
		]));
	}
	return nodes.concat([
		detailHeadersBlock('请求头', flow.request_headers, '复制请求头'),
		sampleBlock('请求正文样本', flow.request_body_sample)
	]);
}

function requestRewriteOutcomeBadge(outcome) {
	const labels = { applied: '已应用', no_change: '无变化', skipped: '已跳过' };
	const tone = outcome === 'applied' ? 'ok' : outcome === 'skipped' ? 'warn' : 'neutral';
	return common.badge(labels[outcome] || outcome || '—', tone);
}

function requestRewriteRulesNode(rewrite) {
	const rules = (rewrite && rewrite.rules) || [];
	if (!rules.length)
		return E('p', { 'class': 'cp-muted' }, '没有记录规则结果。');
	return E('div', { 'class': 'cp-table-scroll' }, [
		E('table', { 'class': 'table cp-rewrite-results' }, [
			E('thead', {}, [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, '规则'),
					E('th', { 'class': 'th' }, '结果'),
					E('th', { 'class': 'th' }, '说明')
				])
			]),
			E('tbody', {}, rules.map(function(rule) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('div', {}, [ rule.name || '（未命名）' ]),
						E('div', { 'class': 'cp-code cp-muted' }, [ rule.id || '—' ])
					]),
					E('td', { 'class': 'td' }, [ requestRewriteOutcomeBadge(rule.outcome) ]),
					E('td', { 'class': 'td' }, [ rule.message || '—' ])
				]);
			}))
		])
	]);
}

function detailResponsePanel(flow) {
	if (flow.scope === 'connection') {
		return [
			E('p', { 'class': 'cp-muted' }, '该连接没有形成完整的 HTTP 请求，因此没有响应内容。')
		];
	}
	return [
		detailHeadersBlock('响应头', flow.response_headers, '复制响应头'),
		sampleBlock('响应正文样本', flow.response_body_sample)
	];
}

function detailOverviewPanel(flow, config, openRequest) {
	const rewrite = flow.request_rewrite;
	const rewriteStatus = rewrite
		? (flow.rewritten ? '已改写' : '规则已执行，无净修改')
		: (flow.rewritten ? '已改写' : '未命中');
	const basicRows = [
		[ 'Flow ID', E('span', { 'class': 'cp-code' }, [ flow.id || '—' ]) ],
		[ '开始时间', common.formatTime(flow.started_at) ],
		[ '完成时间', common.formatTime(flow.completed_at) ],
		[ '设备', deviceLabel(config, flow.device_mac) ],
		[ '协议', PROTOCOL_LABELS[flow.protocol] || flow.protocol || '—' ],
		[ 'Host 来源', HOST_SOURCE_LABELS[flow.host_source] || flow.host_source || '—' ],
		[ 'Host', flow.host || '—' ],
		[ '方法', flow.method || '—' ],
		[ '路径', E('span', { 'class': 'cp-code cp-detail-path' }, [ flow.path || '—' ]) ],
		[ '状态', flow.status ? String(flow.status) : '—' ],
		[ '耗时', flow.duration_ms == null ? '—' : flow.duration_ms + ' ms' ],
		[ '请求字节', common.formatBytes(flow.request_bytes) ],
		[ '响应字节', common.formatBytes(flow.response_bytes) ],
		[ '上游', upstreamLabel(flow) ],
		[ '路由', flow.route_id || '—' ],
		[ '请求修改', rewriteStatus ],
		[ '错误', flow.error ? E('span', { 'class': 'cp-warn' }, [ flow.error ]) : '—' ]
	];
	const connection = flow.connection;
	if (flow.connection_id || connection) {
		basicRows.splice(1, 0,
			[ '连接 ID', E('span', { 'class': 'cp-code' }, [ flow.connection_id || connection?.id || '—' ]) ],
			[ '记录范围', SCOPE_LABELS[flow.scope] || (flow.scope === 'connection' ? '连接' : '请求') ]
		);
	}
	if (connection) {
		const phaseCount = Number.isInteger(connection.phase_count)
			? connection.phase_count : (connection.phases || []).length;
		const requestCount = Number.isInteger(connection.request_count)
			? connection.request_count : (connection.requests || []).length;
		basicRows.push(
			[ '连接状态', connection.status
				? common.badge(PHASE_STATUS_LABELS[connection.status] || connection.status, phaseStatusTone(connection.status))
				: common.badge('进行中', 'neutral') ],
			[ '连接阶段', String(phaseCount) ],
			[ '连接请求', String(requestCount) ]
		);
	}
	const basic = common.kvTable(basicRows);
	const nodes = [ E('h4', { 'class': 'cp-sr-only' }, '基本信息') ];
	if (flow.error) {
		nodes.push(E('div', { 'class': 'cp-flow-error-box', role: 'alert' }, [
			E('strong', {}, flow.scope === 'connection' ? '连接错误' : '请求错误'),
			E('p', {}, flow.error)
		]));
	}
	nodes.push(E('div', { 'class': 'cp-detail-kv' }, [ basic ]));
	if (connection) {
		nodes.push(E('div', { 'class': 'cp-detail-section cp-lifecycle-section' }, [
			detailSectionHead('连接生命周期'),
			E('p', { 'class': 'cp-muted' }, '按实际发生顺序展示连接、请求和响应阶段；错误保留在对应阶段。'),
			phaseTimelineNode(connection),
			detailSectionHead('同一连接下的请求'),
			connectionRequestsNode(connection, flow.id, openRequest)
		]));
	}
	if (rewrite) {
		nodes.push(E('div', { 'class': 'cp-detail-section' }, [
			detailSectionHead('请求修改规则'),
			requestRewriteRulesNode(rewrite)
		]));
	}
	return nodes;
}

CP.views.define('flows', {
	load: function() {
		return this.fetchInitial().catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetchInitial: async function() {
		const pending = clearingSessions.get(CP.session);
		if (pending) {
			let stale = false;
			CP.runtime.onViewReset(() => { stale = true; });
			await pending;
			if (stale) throw common.cancelledError('页面已切换');
		}
		return Promise.all([
			common.call('status', {}),
			common.getConfig(),
			common.call('list_flows', { offset: 0, limit: DEFAULT_LIMIT })
		]).then(function(res) {
			return {
				status: res[0],
				config: res[1].config,
				revision: res[1].revision,
				flows: flowRows(res[2])
			};
		});
	},

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page cp-flows-page' });

		if (data.error) {
			dom.content(this.root, [
				E('div', { 'class': 'cp-flow-load-error', role: 'alert' }, [
					E('h2', {}, 'Flows'),
					E('p', { 'class': 'cp-warn' }, [ '读取 flow 列表失败：' + data.error.message ]),
					common.button('重新加载', { 'class': 'cbi-button-apply' }, function() { window.location.reload(); })
				])
			]);
			return this.root;
		}

		this.store = { status: data.status, config: data.config, revision: data.revision };
		CP.runtime.onViewReset(() => {
			this.disposed = true;
			this.stopFollowing();
			this.pendingStats?.abort();
			this.pendingStats = this.pendingList = this.pendingDialog = this.pendingDetail = null;
			this.detail = null;
			this.unbindDetailEscape();
		});
		this.pendingDetail = null;
		this.detail = null;
		this.detailPanels = null;
		this.detailTabButtons = null;
		this.detailScroll = {};
		this.detailTrigger = null;
		this.detailReturnScroll = null;
		this.newFlowIds = null;
		this.tableBody = null;
		this.rowNodes = [];
		this.state = {
			filters: defaultFilters(),
			sort: '',
			offset: 0,
			flows: data.flows,
			lastCount: data.flows.length,
			selected: []
		};
		this.draw();
		return this.root;
	},

	draw: function() {
		dom.content(this.root, this.build());
	},
	stopFollowing: function() {
		if (!this.following)
			return;
		clearTimeout(this.following.timer);
		this.following = null;
		this.followButton.textContent = '自动刷新';
		this.followButton.setAttribute('aria-pressed', 'false');
		this.followHint.textContent = '';
	},

	toggleFollow: function() {
		if (this.following)
			return this.stopFollowing();
		if (this.state.offset || this.pendingList)
			return;
		const session = this.following = {};
		const owner = CP.session;
		this.followButton.textContent = '暂停刷新';
		this.followButton.setAttribute('aria-pressed', 'true');
		this.followHint.textContent = `每 ${FOLLOW_SECONDS} 秒刷新首页`;
		const current = () => this.following === session && document.contains(this.root);
		const busy = () => {
			if (CP.auth.loggingOut || document.hidden || this.pendingDetail || document.querySelector('.cp-modal-body'))
				return true;
			const active = document.activeElement;
			if (!this.records.contains(active))
				return false;
			if (!this.detail)
				return true;
			if (active.classList?.contains('cp-flow-table'))
				return false;
			const row = closestFlowRow(active);
			return !(active.classList?.contains('cp-flow-detail') && flowRowContainsId(row, this.detail.id));
		};
		const schedule = () => { session.timer = setTimeout(poll, FOLLOW_SECONDS * 1000); };
		const poll = async () => {
			if (!current())
				return;
			if (pollingSessions.has(owner) || busy()) {
				schedule();
				return;
			}
			pollingSessions.add(owner);
			try {
				const result = await common.call('list_flows', buildFlowQuery(this.state.filters, 0));
				if (!current())
					return;
				const rows = flowRows(result);
				if (!busy() && (rows.length !== this.state.flows.length || rows.some((row, i) => row.id !== this.state.flows[i].id))) {
					const previous = new Set(this.state.flows.map(row => row.id));
					this.newFlowIds = new Set(rows.filter(row => !previous.has(row.id)).map(row => row.id));
					this.pruneCompareSelection(rows);
					this.state.flows = rows;
					this.state.lastCount = rows.length;
					this.drawRecords(true);
				}
				this.followHint.textContent = `每 ${FOLLOW_SECONDS} 秒 · 最近检查 ${new Date().toLocaleTimeString()}`;
				schedule();
			} catch (err) {
				if (current()) {
					this.stopFollowing();
					common.notifyError(err);
				}
			} finally {
				pollingSessions.delete(owner);
			}
		};
		schedule();
	},

	refreshOptions: function(mac) {
		const config = this.store.config || {};
		const devices = config.devices || [];
		const options = devices.map(d => E('option', { value: d.mac }, (d.name || '未命名') + '（' + d.mac + '）'));
		if (mac && !devices.some(d => d.mac === mac))
			options.push(E('option', { value: mac }, '历史设备（' + mac + '）'));
		dom.content(this.deviceFilter, [ E('option', { value: '' }, '全部设备'), ...options ]);
		this.deviceFilter.value = mac || '';
		const names = new Set([ 'direct', ...(config.upstreams || []).map(u => u.name).filter(Boolean) ]);
		dom.content(this.upstreamNames, Array.from(names, value => E('option', { value })));
	},

	// 仅显式应用或重置会回填草稿。列表、统计和配置回包不重建表单。
	applyFilters: function(filters) {
		this.refreshOptions(filters.device_mac);
		for (const key of [ 'keyword', 'method', 'protocol', 'status', 'host', 'upstream', 'since', 'until', 'limit' ])
			this[key + 'Filter'].value = String(filters[key] ?? '');
		this.advanced.open = !!(filters.device_mac || filters.host || filters.upstream || filters.since || filters.until || filters.limit !== DEFAULT_LIMIT);
		validateFilters(filters);
		return this.queryNow(this.readFilters(), 0);
	},

	build: function() {
		var self = this;
		var filters = this.state.filters;

		this.keywordFilter = common.input(filters.keyword, {
			id: 'cp-flow-keyword', name: 'keyword', placeholder: '搜索 Host 或路径', type: 'search',
			'aria-label': '搜索 Host 或路径'
		});
		this.methodFilter = common.input(filters.method, {
			id: 'cp-flow-method', name: 'method', list: 'cp-methods', placeholder: '方法',
			'aria-label': '请求方法'
		});
		this.protocolFilter = common.select([ { value: '', label: '全部协议' } ].concat(
			Object.entries(PROTOCOL_LABELS).map(([ value, label ]) => ({ value, label }))
		), filters.protocol, { id: 'cp-flow-protocol', name: 'protocol', 'aria-label': '协议' });
		this.statusFilter = common.input(filters.status, {
			id: 'cp-flow-status', name: 'status', list: 'cp-statuses', placeholder: '状态 404 / 5xx',
			'aria-label': '状态', 'aria-describedby': 'cp-flow-filter-help',
			title: 'failed 匹配 4xx、5xx 或有错误的记录；error 只匹配有错误的记录。'
		});
		this.deviceFilter = common.select([], '', { name: 'device_mac' });
		this.hostFilter = common.input(filters.host, { name: 'host', placeholder: '例如 example.com' });
		this.upstreamFilter = common.input(filters.upstream, { name: 'upstream', list: 'cp-flow-upstream-list', placeholder: 'direct 或上游名称' });
		this.upstreamNames = E('datalist', { id: 'cp-flow-upstream-list' });
		this.refreshOptions(filters.device_mac);
		this.sinceFilter = common.input(filters.since, { name: 'since', type: 'datetime-local', step: 'any' });
		this.untilFilter = common.input(filters.until, { name: 'until', type: 'datetime-local', step: 'any' });
		this.limitFilter = common.select(LIMIT_OPTIONS.map(function(limit) {
			return { value: limit, label: limit + ' 条' };
		}), String(filters.limit), { name: 'limit' });

		const submit = () => common.press(null, () => self.queryNow(self.readFilters(), 0));
		const queryButton = this.queryButton = common.button('查询', { 'class': 'cbi-button-apply' }, submit);
		const clearButton = this.clearButton = common.button('清空全部 Flows', { 'class': 'cbi-button-negative' }, () => this.clearFlows().catch(common.notifyError));
		const refreshButton = this.refreshButton = common.button('刷新', { 'class': 'btn' }, () => {
			if (!this.pendingList) this.refresh().catch(common.notifyError);
		});
		this.followButton = common.button('自动刷新', {
			'class': 'btn', 'aria-pressed': 'false', disabled: this.state.offset > 0,
			title: this.state.offset ? '回到第一页后可开启' : '定时检查已提交条件的第一页'
		}, () => this.toggleFollow());
		this.followHint = E('span', { 'class': 'cp-muted' }, this.state.offset ? '仅首页可自动刷新' : '');

		const resetButton = common.button('重置筛选', { 'class': 'btn' }, () => common.press(null, () => self.applyFilters(defaultFilters())));
		const advanced = this.advanced = E('details', {
			'class': 'cp-flow-more cp-flow-advanced',
			open: !!(filters.device_mac || filters.host || filters.upstream || filters.since || filters.until || filters.limit !== DEFAULT_LIMIT)
		}, [
			E('summary', {}, '设备、上游与时间范围'),
			E('div', { 'class': 'cp-flow-grid' }, [
				common.formRow('设备', this.deviceFilter),
				common.formRow('Host 精确匹配', this.hostFilter),
				common.formRow('上游', this.upstreamFilter),
				common.formRow('起始时间（含）', this.sinceFilter),
				common.formRow('结束时间（不含）', this.untilFilter),
				common.formRow('每页条数', this.limitFilter)
			])
		]);
		const fields = E('div', { 'class': 'cp-flow-filters', keydown: function(ev) {
			if (ev.key === 'Enter' && !ev.isComposing && ev.target.tagName === 'INPUT' && ev.target.name !== 'preset_name') {
				ev.preventDefault();
				submit();
			}
		} }, [
			E('div', { 'class': 'cp-flow-query' }, [
				E('div', { 'class': 'cp-flow-query-field cp-flow-search-field' }, [ this.keywordFilter ]),
				E('div', { 'class': 'cp-flow-query-field cp-flow-method-field' }, [ this.methodFilter ]),
				E('div', { 'class': 'cp-flow-query-field cp-flow-protocol-field' }, [ this.protocolFilter ]),
				E('div', { 'class': 'cp-flow-query-field cp-flow-status-field' }, [ this.statusFilter ]),
				queryButton,
				resetButton
			]),
			E('div', { 'class': 'cp-flow-query-extra' }, [
				E('div', { 'class': 'cp-flow-options' }, [ advanced, presetControls(this) ]),
				E('div', { 'class': 'cp-flow-query-actions' }, [ refreshButton, this.followButton, this.followHint, clearButton ])
			]),
			E('p', { id: 'cp-flow-filter-help', 'class': 'cp-sr-only' },
				'在已保存的会话中查询。failed 匹配 4xx、5xx 或有错误的记录；error 只匹配有错误的记录。'),
			E('datalist', { id: 'cp-methods' }, [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS' ].map(value => E('option', { value }))),
			E('datalist', { id: 'cp-statuses' }, [
				E('option', { value: 'failed' }, '失败：4xx、5xx 或记录了错误'),
				E('option', { value: 'error' }, '仅记录了错误'),
				[ '1xx', '2xx', '3xx', '4xx', '5xx' ].map(value => E('option', { value }))
			]),
			this.upstreamNames
		]);

		const snapshot = this.snapshot = E('div', { 'class': 'cp-flow-snapshot', hidden: true });
		this.loadingHint = E('span', { 'class': 'cp-muted', role: 'status' });
		this.rangeText = E('span', { 'class': 'cp-flow-range' });
		const statsButton = this.statsButton = common.button('全部匹配统计', { 'class': 'btn' }, async () => {
			if (this.pendingList || this.pendingStats)
				return;
			const ticket = this.pendingStats = new AbortController();
			statsButton.disabled = true;
			statsButton.textContent = '统计中…';
			try {
				const stats = await common.call('flow_stats', buildFlowQuery(this.state.filters), ticket.signal);
				if (!validStats(stats))
					throw new Error('flow_stats 响应缺少有效统计');
				if (ticket === this.pendingStats)
					dom.content(snapshot, [
						statsPanel(stats, true),
						E('p', { 'class': 'cp-muted' }, `统计完成：${new Date().toLocaleString()} · 快照不会自动更新`)
					]);
			} catch (err) {
				if (ticket === this.pendingStats)
					common.notifyError(err);
			} finally {
				if (ticket === this.pendingStats) {
					this.pendingStats = null;
					statsButton.disabled = false;
					statsButton.textContent = '全部匹配统计';
				}
			}
		});
		this.prevButton = common.button('上一页', { 'class': 'btn', disabled: true }, () => {
			if (!this.pendingList && this.state.offset > 0)
				this.queryNow(this.state.filters, Math.max(0, this.state.offset - this.state.filters.limit)).catch(common.notifyError);
		});
		this.nextButton = common.button('下一页', { 'class': 'btn', disabled: true }, () => {
			if (!this.pendingList && this.state.lastCount >= this.state.filters.limit)
				this.queryNow(this.state.filters, this.state.offset + this.state.filters.limit).catch(common.notifyError);
		});
		const sort = this.pageSort = common.select(PAGE_SORTS, this.state.sort, { name: 'page_sort', id: 'cp-page-sort' });
		sort.addEventListener('change', function() {
			self.state.sort = sort.value;
			self.reorderRows();
		});
		const download = this.downloadButton = common.button('导出本页统计', {
			'class': 'btn cp-flow-download',
			title: '仅导出当前页汇总数字，不含请求内容'
		}, function() {
			if (self.pendingList || !self.state.flows.length) return;
			common.downloadText('flow-page-stats.json', JSON.stringify(pageStats(self.state.flows), null, 2), 'application/json');
		});
		const compare = this.compareButton = common.button('对比所选', { 'class': 'btn cp-flow-compare' }, () => self.compareSelected());
		const clearCompare = this.clearCompareButton = common.button('清除选择', { 'class': 'btn cp-flow-clear-compare' }, () => self.resetCompareSelection());
		this.compareHint = E('span', { 'class': 'cp-muted cp-compare-hint' }, '勾选两条记录后对比');
		this.pageStatsHost = E('div', { 'class': 'cp-flow-page-stats' });
		this.chartHost = E('div', { 'class': 'cp-flow-chart' });
		this.recordTools = E('div', { 'class': 'cp-flow-tools cp-flow-record-tools' }, [
			E('label', { 'for': sort.id }, '本页排序'), sort, download, compare, clearCompare, this.compareHint
		]);
		this.tableHost = E('div', { 'class': 'cp-flow-table-host' });
		this.records = E('div', { 'class': 'cp-flow-records' }, [
			E('div', { 'class': 'cp-flow-records-bar' }, [
				E('div', { 'class': 'cp-flow-records-range' }, [ this.rangeText, this.loadingHint ]),
				E('div', { 'class': 'cp-flow-records-actions' }, [ statsButton, this.prevButton, this.nextButton ])
			]),
			snapshot, this.pageStatsHost, this.recordTools, this.chartHost, this.tableHost
		]);
		this.detailHost = E('aside', {
			'class': 'cp-flow-inspector',
			hidden: true,
			role: 'complementary',
			'aria-labelledby': 'cp-flow-detail-title'
		});
		this.workspace = E('div', { 'class': 'cp-flow-workspace' }, [
			E('section', { 'class': 'cp-flow-pane cp-flow-list-pane', 'aria-label': 'Flows 筛选与记录' }, [
				fields,
				this.records
			]),
			this.detailHost
		]);
		this.captureHost = E('div', { 'class': 'cp-flow-capture-host' });
		const header = E('header', { 'class': 'cp-flows-head' }, [
			E('h2', {}, 'Flows'),
			this.captureHost
		]);
		this.updateCaptureStatus();
		this.drawRecords();
		return [ header, this.workspace ];
	},

	updateCaptureStatus: function() {
		if (!this.captureHost)
			return;
		const enabled = this.store?.status?.capture_enabled;
		if (typeof enabled !== 'boolean') {
			dom.content(this.captureHost, []);
			return;
		}
		dom.content(this.captureHost, [
			E('span', { 'class': 'cp-flow-capture ' + (enabled ? 'is-on' : 'is-off') }, [
				E('span', { 'class': 'cp-flow-capture-dot', 'aria-hidden': 'true' }),
				enabled ? '数据面捕获已开启' : '数据面捕获已关闭'
			])
		]);
	},

	drawRecords: function(preserveScroll = false) {
		const self = this;
		if (!Array.isArray(this.state.selected))
			this.state.selected = [];
		const config = this.store.config || {};
		const flows = this.state.flows;
		const oldTable = this.tableHost?.querySelector('.cp-flow-table');
		const oldChart = this.chartHost?.querySelector('.cp-waterfall');
		const scrollLeft = preserveScroll && oldTable ? oldTable.scrollLeft : 0;
		const scrollTop = preserveScroll && oldTable ? oldTable.scrollTop : 0;
		const active = document.activeElement;
		const activeDetailId = preserveScroll && active?.classList?.contains('cp-flow-detail')
			? closestFlowRow(active)?.getAttribute('data-flow-id') : null;
		const tableFocused = preserveScroll && !!active?.classList?.contains('cp-flow-table');
		const chartOpen = oldChart ? oldChart.open : false;
		const hasFlows = flows.length > 0;

		const start = hasFlows ? this.state.offset + 1 : 0;
		const end = this.state.offset + flows.length;
		if (hasFlows) {
			dom.content(this.rangeText, [
				E('span', {}, `显示第 ${start}–${end} 条`),
				E('span', { 'class': 'cp-flow-range-detail' }, `（本页 ${flows.length} 条）`)
			]);
		} else {
			this.rangeText.textContent = this.state.offset ? `当前页为空（从第 ${this.state.offset + 1} 条起）` : '未显示记录';
		}
		const showPager = hasFlows || this.state.offset > 0;
		this.prevButton.hidden = !showPager;
		this.nextButton.hidden = !showPager;
		this.prevButton.disabled = !showPager || this.state.offset === 0;
		this.nextButton.disabled = !hasFlows || this.state.lastCount < this.state.filters.limit;

		this.pageStatsHost.hidden = !hasFlows;
		this.recordTools.hidden = !hasFlows;
		this.chartHost.hidden = !hasFlows;
		this.downloadButton.hidden = !hasFlows;
		this.tableBody = null;
		this.rowNodes = [];
		this.displayEntries = [];

		if (!hasFlows) {
			dom.content(this.pageStatsHost, []);
			dom.content(this.chartHost, []);
			const filtered = hasActiveFilters(this.state.filters);
			const title = this.state.offset ? '本页没有记录' : filtered ? '没有符合当前条件的记录' : '暂无已保存的抓包记录';
			const hint = this.state.offset
				? '请使用上一页返回已有记录。'
				: filtered
					? '可以调整或重置筛选条件后再查询。'
					: '产生并保存新会话后，这里会出现记录。';
			const empty = E('div', { 'class': 'cp-flow-empty' }, [
				E('p', { 'class': 'cp-flow-empty-title' }, title),
				E('p', { 'class': 'cp-muted' }, hint),
				filtered && !this.state.offset
					? common.button('清除筛选条件', { 'class': 'btn' }, () => common.press(null, () => this.applyFilters(defaultFilters())))
					: null
			]);
			dom.content(this.tableHost, [ empty ]);
			this.updateCompareControls();
			return;
		}

		dom.content(this.pageStatsHost, [ statsPanel(pageStats(flows)) ]);
		const chart = waterfall(flows);
		dom.content(this.chartHost, chart ? [ chart ] : []);
		if (chart && chartOpen)
			chart.open = true;

		const header = E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th cp-col-check', scope: 'col' }, [ E('span', { 'class': 'cp-sr-only' }, '对比') ]),
			E('th', { 'class': 'th cp-col-request', scope: 'col' }, '请求'),
			E('th', { 'class': 'th cp-col-status', scope: 'col' }, '状态'),
			E('th', { 'class': 'th cp-col-time', scope: 'col' }, '时间'),
			E('th', { 'class': 'th cp-col-duration', scope: 'col' }, '耗时'),
			E('th', { 'class': 'th cp-col-size', scope: 'col', title: '请求 / 响应字节' }, '大小'),
			E('th', { 'class': 'th cp-col-upstream', scope: 'col' }, '上游'),
			E('th', { 'class': 'th cp-col-action', scope: 'col' }, '操作')
		]);

		const entries = groupFlowEntries(flows);
		this.displayEntries = entries;
		const rows = entries.map(function(entry) {
			const flow = entry.primary;
			const requestCount = entry.flows.filter(item => item.scope !== 'connection').length;
			const connectionLabel = entry.connectionId
				? (requestCount ? '连接 · 本页 ' + requestCount + ' 个请求' : '连接 · 无请求')
				: '';
			const detailActive = !!self.detail?.id && entry.flows.some(item => item.id === self.detail.id);
			const selectBox = common.checkbox(self.state.selected.includes(flow.id), {
				'class': 'cp-compare-select',
				'value': flow.id,
				'aria-label': '选择对比：' + [ flow.method || '—', flow.host || '', flow.path || '', flow.id || '' ].join(' ')
			});
			selectBox.addEventListener('change', function() { self.selectCompareFlow(flow, selectBox); });
			const detailButton = common.button('详情', {
				'class': 'btn cp-flow-detail',
				'aria-label': '查看详情：' + [ flow.method || '—', flow.host || '', flow.path || '', flow.id || '' ].join(' ')
			}, () => self.loadDetail(flow.id, detailButton, detailButton));
			const group = statusGroup(flow.status);
			const tone = flow.error || group === '5xx' ? 'error' : group === '4xx' ? 'warn' : group === 'other' ? 'neutral' : 'ok';
			const statusCell = [ flow.status ? common.badge(String(flow.status), tone) : '—' ];
			if (flow.error)
				statusCell.push(E('span', { 'class': 'cp-flow-error cp-warn', title: flow.error }, [ flow.error ]));
			const time = flowTimeParts(flow.started_at);
			const duration = flow.duration_ms == null ? '—' : flow.duration_ms + ' ms';
			const protocols = PROTOCOL_LABELS[flow.protocol] || flow.protocol || '—';
			const hostSource = HOST_SOURCE_LABELS[flow.host_source] || flow.host_source || '—';
			const device = deviceShortLabel(config, flow.device_mac);
			const deviceFull = deviceLabel(config, flow.device_mac);
			const requestLabel = flow.scope === 'connection'
				? [ '连接', flow.host || '' ].join(' ')
				: [ flow.method || '—', flow.host || '', flow.path || '' ].join(' ');
			const compact = E('div', { 'class': 'cp-flow-compact-extra', title: requestLabel }, [
				E('span', {}, time.time || '—'),
				time.date ? E('span', { 'class': 'cp-flow-compact-date' }, time.date) : null,
				E('span', {}, duration),
				E('span', {}, '↑' + common.formatBytes(flow.request_bytes) + ' ↓' + common.formatBytes(flow.response_bytes)),
				E('span', { 'class': 'cp-flow-compact-upstream' }, upstreamLabel(flow))
			]);
			const row = E('tr', {
				'class': 'tr cp-flow-row'
					+ (flow.error ? ' cp-flow-row-error' : '')
					+ (entry.connectionId ? ' cp-flow-connection-row' : '')
					+ (entry.flows.some(item => self.newFlowIds?.has(item.id)) ? ' cp-flow-row-new' : '')
					+ (detailActive ? ' cp-flow-row-active' : ''),
				'data-flow-id': flow.id,
				'data-flow-ids': entry.flows.map(item => item.id).join(' '),
				'data-connection-id': entry.connectionId || null,
				'aria-current': detailActive ? 'true' : null
			}, [
				E('td', { 'class': 'td cp-compare-cell cp-col-check' }, [ selectBox ]),
				E('td', { 'class': 'td cp-col-request' }, [
					E('div', { 'class': 'cp-flow-request-main' }, [
						E('span', { 'class': 'cp-method cp-flow-method', title: '请求方法：' + (flow.method || '—') }, flow.method || '—'),
						E('span', { 'class': 'cp-flow-host', title: 'Host：' + (flow.host || '—') }, flow.host || '—'),
						E('span', { 'class': 'cp-flow-path', title: '路径：' + (flow.path || '—') }, flow.path || '—')
					]),
					E('div', { 'class': 'cp-flow-request-meta' }, [
						E('span', { title: '协议：' + protocols }, protocols),
						E('span', { title: 'Host 来源：' + hostSource }, hostSource),
						E('span', { title: '设备：' + deviceFull }, device),
						connectionLabel ? E('span', { 'class': 'cp-connection-flag' }, connectionLabel) : null,
						flow.rewritten ? E('span', {
							'class': 'cp-rewrite-flag',
							title: '上游收到的请求与客户端原始请求存在差异'
						}, '已改写') : null
					]),
					compact
				]),
				E('td', { 'class': 'td cp-col-status' }, statusCell),
				E('td', { 'class': 'td cp-col-time' }, [
					E('span', { 'class': 'cp-time-clock' }, time.time),
					time.date ? E('span', { 'class': 'cp-time-date' }, time.date) : null
				]),
				E('td', { 'class': 'td cp-col-duration cp-flow-number' }, duration),
				E('td', { 'class': 'td cp-col-size cp-flow-number' }, [
					E('span', {}, '↑ ' + common.formatBytes(flow.request_bytes)),
					E('span', {}, '↓ ' + common.formatBytes(flow.response_bytes))
				]),
				E('td', { 'class': 'td cp-col-upstream' }, [
					E('span', { 'class': 'cp-flow-upstream', title: '上游：' + upstreamLabel(flow) }, upstreamLabel(flow))
				]),
				E('td', { 'class': 'td cp-col-action' }, [ detailButton ])
			]);
			row.addEventListener('click', function(ev) {
				if (self.detail?.id === flow.id || !rowClickOpensDetail(ev.target, row))
					return;
				const selection = window.getSelection?.();
				if (selection && String(selection).trim())
					return;
				self.loadDetail(flow.id, detailButton, detailButton);
			});
			return row;
		});
		this.rowNodes = rows;
		const body = this.tableBody = E('tbody');
		const indices = this.sortedFlowIndices();
		dom.content(body, indices.map(index => rows[index]));
		const table = E('div', {
			'class': 'cp-table-scroll cp-flow-table',
			tabindex: '0',
			role: 'region',
			'aria-label': '本页会话列表'
		}, [
			E('table', { 'class': 'table cp-flow-table-grid' }, [
				E('caption', { 'class': 'cp-sr-only' }, '本页会话列表'),
				E('thead', {}, header),
				body
			])
		]);
		dom.content(this.tableHost, [ table ]);
		if (preserveScroll) {
			table.scrollLeft = scrollLeft;
			table.scrollTop = scrollTop;
			if (activeDetailId) {
				const row = Array.from(this.tableBody.querySelectorAll('.cp-flow-row')).find(function(candidate) {
					const ids = (candidate.getAttribute('data-flow-ids') || candidate.getAttribute('data-flow-id') || '').split(' ');
					return ids.includes(activeDetailId);
				});
				const trigger = row?.querySelector('.cp-flow-detail');
				if (trigger && !trigger.disabled)
					trigger.focus();
				else if (this.closeButton)
					this.closeButton.focus();
			} else if (tableFocused) {
				table.focus();
			}
		}
		this.updateCompareControls();
	},

	sortedFlowIndices: function() {
		const entries = this.displayEntries || this.state.flows.map(function(flow) {
			return { connectionId: '', primary: flow, flows: [flow] };
		});
		const indices = entries.map((_, index) => index);
		const key = this.state.sort;
		if (key)
			indices.sort((a, b) => (entries[b].primary[key] ?? -1) - (entries[a].primary[key] ?? -1));
		return indices;
	},

	reorderRows: function() {
		if (!this.tableBody || !this.rowNodes.length)
			return;
		dom.content(this.tableBody, this.sortedFlowIndices().map(index => this.rowNodes[index]));
		const table = this.tableHost?.querySelector('.cp-flow-table');
		if (table)
			table.scrollTop = 0;
	},

	readFilters: function() {
		for (const [ field, label ] of [ [this.sinceFilter, '起始时间'], [this.untilFilter, '结束时间'] ]) {
			if (field.validity?.badInput || field.validity?.valid === false) {
				this.advanced.open = true;
				field.focus();
				throw new Error(label + '不完整或格式非法，请补全或清除');
			}
		}
		var limit = parseInt(this.limitFilter.value, 10);
		if (!(limit > 0))
			limit = DEFAULT_LIMIT;
		var filters = {
			keyword: this.keywordFilter.value.trim(),
			method: this.methodFilter.value.trim(),
			protocol: this.protocolFilter.value,
			status: this.statusFilter.value.trim().toLowerCase(),
			device_mac: this.deviceFilter.value || '',
			host: this.hostFilter.value.trim(),
			upstream: this.upstreamFilter.value.trim(),
			since: this.sinceFilter.value || '',
			until: this.untilFilter.value || '',
			limit: limit
		};
		return validateFilters(filters);
	},

	refresh: function() {
		return this.queryNow(this.state.filters, 0, true);
	},

	setListBusy: function(busy) {
		if (!this.records)
			return;
		this.records.setAttribute('aria-busy', String(busy));
		this.loadingHint.textContent = this.clearing ? '正在清空，新的查询将在清空结束后执行…' : busy ? '正在加载新列表，当前仍显示上次结果…' : '';
		this.snapshot.hidden = busy;
		this.statsButton.disabled = busy;
		this.statsButton.textContent = '全部匹配统计';
		this.prevButton.disabled = busy || this.prevButton.hidden || !this.state.offset;
		this.nextButton.disabled = busy || this.nextButton.hidden || this.state.lastCount < this.state.filters.limit;
		this.refreshButton.disabled = busy;
		this.followButton.disabled = busy || this.state.offset > 0;
		this.followButton.title = this.state.offset ? '回到第一页后可开启' : '定时检查已提交条件的第一页';
		this.followHint.textContent = this.state.offset ? '仅首页可自动刷新' : '';
		this.records.querySelectorAll('.cp-compare-select, .cp-flow-detail, .cp-flow-download').forEach(control => { control.disabled = busy; });
		if (this.detailRetryButton)
			this.detailRetryButton.disabled = busy;
		this.updateCompareControls();
	},

	beginList: function(ticket) {
		this.stopFollowing();
		this.pendingStats?.abort();
		this.pendingStats = null;
		if (this.pendingDetail)
			this.closeDetail({ restoreFocus: false });
		this.pendingList = ticket;
		this.setPendingDialog(null);
		this.resetCompareSelection();
		this.setListBusy(true);
	},

	replaceRows: function(filters, offset, rows) {
		this.newFlowIds = null;
		Object.assign(this.state, { filters, offset, flows: rows, lastCount: rows.length });
		dom.content(this.snapshot, []);
		this.drawRecords();
		if (this.detail?.id && !rows.some(row => row.id === this.detail.id))
			this.closeDetail({ restoreFocus: false });
	},

	queryNow: async function(filters, offset, reloadConfig = false) {
		if (this.disposed) return;
		const query = buildFlowQuery(validateFilters(filters), offset);
		if (this.clearing) {
			this.clearing.next = filters;
			return;
		}
		const ticket = { key: JSON.stringify(query) };
		if (this.pendingList?.key === ticket.key) return;
		this.beginList(ticket);
		try {
			const [ result, status, config ] = await Promise.all([
				common.call('list_flows', query),
				reloadConfig && common.call('status', {}),
				reloadConfig && common.getConfig()
			]);
			if (ticket !== this.pendingList)
				return;
			const rows = flowRows(result);
			if (reloadConfig) {
				this.store = { status, config: config.config, revision: config.revision };
				this.refreshOptions(this.deviceFilter.value);
				this.updateCaptureStatus();
			}
			this.replaceRows(filters, offset, rows);
		} catch (err) {
			if (ticket !== this.pendingList)
				return;
			throw common.notifyError(err);
		} finally {
			if (ticket === this.pendingList) {
				this.pendingList = null;
				this.setListBusy(false);
			}
		}
	},

	// 详情、对比与确认框共用展示顺序，旧响应不能抢占新操作。
	setPendingDialog: function(ticket) {
		if (this.pendingDialog?.button)
			this.pendingDialog.button.disabled = false;
		this.pendingDialog = ticket;
		if (ticket?.button)
			ticket.button.disabled = true;
		this.updateCompareControls();
	},

	confirmAction: function(...args) {
		this.setPendingDialog(null);
		return common.confirm(...args);
	},

	clearFlows: async function() {
		if (this.clearButton.disabled || this.disposed) return;
		this.clearButton.disabled = true;
		try {
			const ok = await this.confirmAction('清空 Flows', '确定删除全部已记录的 flow？此操作不可恢复。', '清空', true, () => this.clearButton.disabled ? this.queryButton : this.clearButton);
			if (!ok || this.disposed) return;
			const owner = CP.session;
			const barrier = this.clearing = {};
			this.beginList(barrier);
			// 切出再回到同一会话时也必须等写操作完成，旧页面不得主动重查。
			const write = common.call('clear_flows', {}).then(result => {
				if (result?.cleared !== true) throw new Error('清空响应缺少成功标记，请刷新核实');
				return true;
			}).catch(err => {
				if (!this.disposed) common.notifyError(err);
				return false;
			});
			clearingSessions.set(owner, write);
			const cleared = await write;
			clearingSessions.delete(owner);
			this.clearing = null;
			if (this.disposed) return;
			if (cleared) {
				this.replaceRows(this.state.filters, 0, []);
				common.notify('info', '已清空全部 flow');
			}
			this.pendingList = null;
			this.setListBusy(false);
			if (cleared || barrier.next)
				return this.queryNow(barrier.next || this.state.filters, 0);
		} finally {
			this.clearButton.disabled = false;
		}
	},

	pruneCompareSelection: function(rows) {
		const kept = this.state.selected.filter(id => rows.some(row => row.id === id));
		if (kept.length !== this.state.selected.length && this.pendingDialog?.kind === 'compare')
			this.pendingDialog = null;
		this.state.selected = kept;
	},

	selectCompareFlow: function(flow, checkbox) {
		if (this.pendingList || !this.state.flows.includes(flow)) {
			checkbox.checked = false;
			return;
		}
		const selected = this.state.selected;
		const index = selected.indexOf(flow.id);
		if (checkbox.checked) {
			if (index >= 0)
				return;
			if (selected.length >= COMPARE_LIMIT) {
				checkbox.checked = false;
				common.notify('warning', '最多选择两个请求进行对比');
				return;
			}
			selected.push(flow.id);
		} else if (index >= 0) {
			selected.splice(index, 1);
		} else {
			return;
		}
		if (this.pendingDialog?.kind === 'compare')
			this.pendingDialog = null;
		this.updateCompareControls();
	},

	updateCompareControls: function() {
		const count = this.state.selected?.length || 0;
		const hasFlows = !!(this.state.flows?.length);
		if (this.compareButton) {
			this.compareButton.textContent = '对比所选（' + count + '/' + COMPARE_LIMIT + '）';
			this.compareButton.disabled = count !== COMPARE_LIMIT || !!this.pendingList || this.pendingDialog?.kind === 'compare';
		}
		if (this.clearCompareButton)
			this.clearCompareButton.disabled = count === 0 || !hasFlows;
		if (this.compareHint) {
			this.compareHint.hidden = !hasFlows;
			this.compareHint.textContent = count === 0
				? '勾选两条记录后对比'
				: count === 1 ? '再选择 1 条记录即可对比' : '已选择 2 条记录，可对比';
		}
	},

	resetCompareSelection: function() {
		if (this.pendingDialog?.kind === 'compare')
			this.pendingDialog = null;
		this.state.selected = [];
		if (this.records)
			this.records.querySelectorAll('.cp-compare-select').forEach(box => { box.checked = false; });
		this.updateCompareControls();
	},

	compareSelected: async function() {
		if (this.pendingList || this.pendingDialog?.kind === 'compare' || this.state.selected.length !== COMPARE_LIMIT)
			return;
		const ids = this.state.selected.slice();
		const ticket = { kind: 'compare' };
		this.setPendingDialog(ticket);
		try {
			const results = await Promise.all(ids.map(id => common.call('get_flow', { id: id })));
			if (ticket !== this.pendingDialog)
				return;
			const flows = results.map(result => result && result.flow);
			if (flows.some((flow, index) => flow?.id !== ids[index]))
				throw new Error('get_flow 响应缺少匹配的会话');
			this.showComparison(flows[0], flows[1]);
		} catch (err) {
			if (ticket === this.pendingDialog)
				common.notifyError(err);
		} finally {
			if (ticket === this.pendingDialog)
				this.setPendingDialog(null);
		}
	},

	showComparison: function(a, b) {
		common.dialog('请求对比', comparisonContent(a, b, this.store.config || {}), null,
			() => this.compareButton && !this.compareButton.disabled ? this.compareButton : this.queryButton);
	},

	narrowDetailLayout: function() {
		return typeof window.matchMedia === 'function' && window.matchMedia('(max-width: 980px)').matches;
	},

	resolveDetailTrigger: function(id, trigger) {
		if (trigger && document.contains(trigger) && !trigger.disabled)
			return trigger;
		const rows = this.records?.querySelectorAll('.cp-flow-row') || [];
		for (const row of rows) {
			if (!flowRowContainsId(row, id))
				continue;
			const button = row.querySelector('.cp-flow-detail');
			if (button)
				return button;
		}
		return trigger || null;
	},

	bindDetailEscape: function() {
		if (this.detailEscapeHandler)
			return;
		this.detailEscapeHandler = ev => {
			if (ev.key !== 'Escape' || ev.defaultPrevented || !this.detail)
				return;
			if (document.querySelector('.cp-modal-body'))
				return;
			const target = ev.target;
			if (target?.nodeType === 1 && (target.isContentEditable || [ 'input', 'select', 'textarea' ].includes(target.localName)))
				return;
			if (targetInsideClass(target, 'cp-flow-filters'))
				return;
			ev.preventDefault();
			this.closeDetail();
		};
		document.addEventListener('keydown', this.detailEscapeHandler);
	},

	unbindDetailEscape: function() {
		if (!this.detailEscapeHandler)
			return;
		document.removeEventListener('keydown', this.detailEscapeHandler);
		this.detailEscapeHandler = null;
	},

	closeDetail: function(options) {
		options = options || {};
		if (!this.detail)
			return;
		const id = this.detail.id;
		const trigger = this.resolveDetailTrigger(id, this.detail.trigger || this.detailTrigger);
		this.pendingDetail = null;
		this.unbindDetailEscape();
		this.detail = null;
		this.detailPanels = null;
		this.detailTabButtons = null;
		this.detailScroll = {};
		this.detailTrigger = null;
		this.detailRetryButton = null;
		this.detailBody = null;
		if (this.detailHost) {
			dom.content(this.detailHost, []);
			this.detailHost.hidden = true;
		}
		this.workspace?.classList.remove('cp-has-detail');
		this.updateDetailRowMarks();
		if (options.restoreFocus !== false && trigger && document.contains(trigger) && !trigger.disabled)
			trigger.focus();
		if (this.detailReturnScroll != null) {
			window.scrollTo(0, this.detailReturnScroll);
			this.detailReturnScroll = null;
		}
	},

	setDetailTab: function(tabId, focusTab) {
		if (!this.detail || !this.detailPanels || !this.detailPanels[tabId])
			return;
		const previous = this.detail.tab;
		if (previous && this.detailBody)
			this.detailScroll[previous] = this.detailBody.scrollTop;
		this.detail.tab = tabId;
		DETAIL_TABS.forEach(tab => {
			const selected = tab.id === tabId;
			const button = this.detailTabButtons[tab.id];
			const panel = this.detailPanels[tab.id];
			button.setAttribute('aria-selected', String(selected));
			button.setAttribute('tabindex', selected ? '0' : '-1');
			panel.hidden = !selected;
		});
		if (this.detailBody)
			this.detailBody.scrollTop = this.detailScroll[tabId] || 0;
		if (focusTab)
			this.detailTabButtons[tabId].focus();
	},

	updateDetailRowMarks: function() {
		if (!this.tableBody)
			return;
		const activeId = this.detail?.id;
		this.tableBody.querySelectorAll('.cp-flow-row').forEach(row => {
			const ids = (row.getAttribute('data-flow-ids') || row.getAttribute('data-flow-id') || '').split(' ');
			const active = !!activeId && ids.includes(activeId);
			if (active) {
				row.classList.add('cp-flow-row-active');
				row.setAttribute('aria-current', 'true');
			} else {
				row.classList.remove('cp-flow-row-active');
				row.removeAttribute('aria-current');
			}
		});
	},

	renderDetail: function() {
		if (!this.detail || !this.detailHost)
			return;
		this.bindDetailEscape();
		const detail = this.detail;
		const wasHidden = this.detailHost.hidden;
		const narrow = this.narrowDetailLayout();
		if (wasHidden && narrow)
			this.detailReturnScroll = window.scrollY || 0;
		if (wasHidden && !narrow)
			this.detailReturnScroll = null;
		const config = this.store.config || {};
		const row = detail.flow || this.state.flows.find(flow => flow.id === detail.id);
		this.closeButton = common.button('关闭', {
			'class': 'btn cp-inspector-close',
			'aria-label': '关闭 Flow 详情'
		}, () => this.closeDetail());
		const headerNodes = [
			E('div', { 'class': 'cp-inspector-top' }, [
				E('div', { 'class': 'cp-inspector-heading' }, [
					E('span', { 'class': 'cp-inspector-kicker' }, '请求检查器'),
					E('h3', { id: 'cp-flow-detail-title', 'class': 'cp-inspector-title' }, 'Flow 详情')
				]),
				this.closeButton
			])
		];
		if (row) {
			const method = row.method || '—';
			const host = row.host || '—';
			const path = row.path || '—';
			const duration = row.duration_ms == null ? '—' : row.duration_ms + ' ms';
			const group = statusGroup(row.status);
			const tone = row.error || group === '5xx' ? 'error' : group === '4xx' ? 'warn' : group === 'other' ? 'neutral' : 'ok';
			headerNodes.push(E('div', {
				'class': 'cp-inspector-request',
				title: [ method, host, path ].join(' ')
			}, [
				E('span', { 'class': 'cp-method' }, method),
				E('span', { 'class': 'cp-inspector-host' }, host),
				E('span', { 'class': 'cp-inspector-path' }, path)
			]));
			headerNodes.push(E('div', { 'class': 'cp-inspector-facts' }, [
				row.status ? common.badge(String(row.status), tone) : E('span', { 'class': 'cp-muted' }, '无状态码'),
				E('span', {}, duration),
				E('span', {}, '↑ ' + common.formatBytes(row.request_bytes)),
				E('span', {}, '↓ ' + common.formatBytes(row.response_bytes))
			]));
		} else {
			headerNodes.push(E('div', { 'class': 'cp-inspector-request' }, [
				E('span', { 'class': 'cp-code' }, detail.id)
			]));
		}

		let bodyNodes;
		this.detailPanels = null;
		this.detailTabButtons = null;
		this.detailRetryButton = null;
		if (detail.loading) {
			bodyNodes = [
				E('div', { 'class': 'cp-inspector-state', role: 'status' }, [
					E('span', { 'class': 'cp-spinner', 'aria-hidden': 'true' }),
					E('span', {}, '正在读取详情…')
				])
			];
		} else if (detail.error) {
			const retry = this.detailRetryButton = common.button('重试', { 'class': 'btn' }, () => {
				this.loadDetail(detail.id, retry, detail.trigger || this.detailTrigger);
			});
			bodyNodes = [
				E('div', { 'class': 'cp-inspector-state cp-inspector-error', role: 'alert' }, [
					E('p', {}, '读取详情失败：' + detail.error.message),
					E('div', { 'class': 'cp-actions' }, [ retry ])
				])
			];
		} else {
			const flow = detail.flow;
			const content = detail.content || {};
			const protocolRecords = content.protocol_content || [];
			const activeTab = DETAIL_TABS.some(tab => tab.id === detail.tab) ? detail.tab : 'overview';
			detail.tab = activeTab;
			const panels = this.detailPanels = {
				overview: E('div', {
					id: 'cp-flow-panel-overview', 'class': 'cp-detail-panel', role: 'tabpanel',
					'aria-labelledby': 'cp-flow-tab-overview', tabindex: '0'
				}, detailOverviewPanel(flow, config, id => this.loadDetail(id, null, detail.trigger || this.detailTrigger))),
				request: E('div', {
					id: 'cp-flow-panel-request', 'class': 'cp-detail-panel', role: 'tabpanel',
					'aria-labelledby': 'cp-flow-tab-request', tabindex: '0'
				}, detailRequestPanel(flow)),
				response: E('div', {
					id: 'cp-flow-panel-response', 'class': 'cp-detail-panel', role: 'tabpanel',
					'aria-labelledby': 'cp-flow-tab-response', tabindex: '0'
				}, detailResponsePanel(flow)),
				protocol: E('div', {
					id: 'cp-flow-panel-protocol', 'class': 'cp-detail-panel', role: 'tabpanel',
					'aria-labelledby': 'cp-flow-tab-protocol', tabindex: '0'
				}, protocolContentBlock(this.store.status, content))
			};
			const buttons = this.detailTabButtons = {};
			const tabNodes = DETAIL_TABS.map(tab => {
				let label = tab.label;
				if (tab.id === 'protocol' && protocolRecords.length)
					label += '（' + protocolRecords.length + '）';
				const button = E('button', {
					type: 'button', role: 'tab', id: 'cp-flow-tab-' + tab.id,
					'class': 'cp-detail-tab', 'aria-controls': 'cp-flow-panel-' + tab.id,
					'aria-selected': String(tab.id === activeTab),
					tabindex: tab.id === activeTab ? '0' : '-1'
				}, label);
				button.addEventListener('click', () => this.setDetailTab(tab.id, false));
				buttons[tab.id] = button;
				panels[tab.id].hidden = tab.id !== activeTab;
				return button;
			});
			const tablist = E('div', {
				'class': 'cp-detail-tabs', role: 'tablist', 'aria-label': '请求详情内容'
			}, tabNodes);
			tablist.addEventListener('keydown', ev => {
				const order = DETAIL_TABS.map(tab => tab.id);
				let index = order.indexOf(this.detail.tab);
				if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown')
					index = (index + 1) % order.length;
				else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp')
					index = (index + order.length - 1) % order.length;
				else if (ev.key === 'Home')
					index = 0;
				else if (ev.key === 'End')
					index = order.length - 1;
				else
					return;
				ev.preventDefault();
				this.setDetailTab(order[index], true);
			});
			headerNodes.push(tablist);
			bodyNodes = Object.values(panels);
		}

		const body = this.detailBody = E('div', { 'class': 'cp-inspector-body' }, bodyNodes);
		dom.content(this.detailHost, [
			E('div', { 'class': 'cp-inspector-head' }, headerNodes),
			body
		]);
		this.detailHost.hidden = false;
		this.workspace.classList.add('cp-has-detail');
		this.updateDetailRowMarks();
		if (narrow) {
			if (!this.detailHost.contains(document.activeElement) && this.closeButton)
				this.closeButton.focus();
			if (wasHidden)
				window.scrollTo(0, 0);
		}
	},

	loadDetail: async function(id, button, trigger) {
		if (this.pendingList || this.pendingDetail?.id === id)
			return;
		if (this.detail?.id === id && this.detail.flow)
			return;
		const previousTab = this.detail?.tab || 'overview';
		this.detailTrigger = trigger || this.detailTrigger || button || null;
		const ticket = { id };
		this.setPendingDialog(null);
		this.pendingDetail = ticket;
		const summary = this.state.flows.find(row => row.id === id) || null;
		this.detail = { id, loading: true, tab: previousTab, trigger: this.detailTrigger, summary };
		this.renderDetail();
		try {
			const [ result, content ] = await Promise.all([
				common.call('get_flow', { id }),
				common.call('get_flow_content', { id }).catch(err => {
					if (err.cancelled || err.reported)
						throw err;
					return { error: common.normalizeError(err) };
				})
			]);
			if (ticket !== this.pendingDetail)
				return;
			if (result?.flow?.id !== id)
				throw new Error('get_flow 响应缺少匹配的会话');
			this.showDetail(result.flow, content);
		} catch (err) {
			if (ticket === this.pendingDetail) {
				const normalized = common.normalizeError(err);
				common.notifyError(normalized);
				this.showDetailError(id, normalized);
			}
		} finally {
			if (ticket === this.pendingDetail)
				this.pendingDetail = null;
		}
	},

	showDetail: function(flow, contentResult) {
		this.detail = {
			id: flow.id,
			flow,
			content: contentResult || {},
			tab: this.detail?.tab || 'overview',
			trigger: this.detailTrigger || this.detail?.trigger || null
		};
		this.detailScroll = {};
		this.renderDetail();
	},

	showDetailError: function(id, error) {
		const summary = this.state.flows.find(row => row.id === id) || null;
		this.detail = {
			id,
			error: common.normalizeError(error),
			tab: this.detail?.tab || 'overview',
			trigger: this.detailTrigger || this.detail?.trigger || null,
			summary
		};
		this.renderDetail();
	}
});
})(window.CaptureProxy);
