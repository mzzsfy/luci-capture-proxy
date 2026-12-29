'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

var DEFAULT_LIMIT = 20;
var LIMIT_OPTIONS = [ 10, 20, 50, 100 ];
var PROTOCOL_LABELS = { http1: 'HTTP/1.1', h2: 'HTTP/2', websocket: 'WebSocket' };
var HOST_SOURCE_LABELS = { fake: 'fake 映射', sni: 'TLS SNI', host: 'Host/authority', ip_san: 'IP-SAN' };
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

function defaultFilters() {
	return { device_mac: '', host: '', upstream: '', keyword: '', method: '', protocol: '', status: '', since: '', until: '', limit: DEFAULT_LIMIT };
}

function loadPresets(key) {
	try {
		const stored = JSON.parse(window.localStorage.getItem(key) || '[]');
		const fields = Object.keys(defaultFilters());
		return stored.filter(item => item && typeof item.name === 'string' && item.name.trim() &&
			item.name.length <= PRESET_NAME_LIMIT && item.filters && LIMIT_OPTIONS.includes(item.filters.limit) &&
			fields.every(field => field === 'limit' || typeof item.filters[field] === 'string'));
	} catch (_) {
		return [];
	}
}

function presetControls(view) {
	const key = 'capture-proxy:flow-filters:' + CP.session.username;
	const panel = E('details', { 'class': 'cp-flow-more cp-presets' });
	function draw(selected) {
		const items = loadPresets(key);
		const select = common.select([ { value: '', label: '选择已保存的筛选' } ].concat(
			items.map(item => ({ value: item.name, label: item.name }))
		), selected, { name: 'saved_filter', 'aria-label': '常用筛选' });
		const name = common.input('', { name: 'preset_name', placeholder: '例如：失败请求', maxlength: PRESET_NAME_LIMIT, 'aria-label': '筛选名称' });
		function store(next, choice) {
			try {
				window.localStorage.setItem(key, JSON.stringify(next));
			} catch (_) {
				throw new Error('无法写入浏览器本地存储，请检查站点权限和剩余空间');
			}
			draw(choice);
		}
		const save = common.button('保存筛选', { 'class': 'btn' }, () => common.press(save, async () => {
			const label = name.value.trim();
			if (!label)
				throw new Error('请填写筛选名称');
			const filters = view.readFilters();
			if (loadPresets(key).some(item => item.name === label) && !await view.confirmAction('覆盖筛选', `替换“${label}”的条件？`, '覆盖', false))
				return;
			store(loadPresets(key).filter(item => item.name !== label).concat({ name: label, filters }), label);
			common.notify('info', '已在当前浏览器保存筛选');
		}));
		const apply = common.button('应用筛选', { 'class': 'btn' }, () => common.press(apply, () => {
			const saved = loadPresets(key).find(item => item.name === select.value);
			if (!saved) {
				draw('');
				throw new Error('该筛选不存在或已无法读取，已更新列表');
			}
			return view.queryNow(saved.filters, 0);
		}));
		const remove = common.button('删除筛选', { 'class': 'btn' }, () => common.press(remove, async () => {
			const label = select.value;
			if (await view.confirmAction('删除筛选', `删除浏览器内的“${label}”？不会删除会话。`, '删除', true))
				store(loadPresets(key).filter(item => item.name !== label), '');
		}));
		const sync = () => { apply.disabled = remove.disabled = !select.value; };
		select.addEventListener('change', sync);
		sync();
		dom.content(panel, [
			E('summary', {}, `常用筛选（${items.length}）`),
			E('div', { 'class': 'cp-actions' }, [ select, apply, remove ]),
			E('div', { 'class': 'cp-actions' }, [ name, save ]),
			E('p', { 'class': 'cp-muted' }, '保存当前表单，包括关键字和时间范围。仅以明文保存在本浏览器，退出后仍保留，请勿在共用设备上保存敏感条件。')
		]);
	}
	draw('');
	return panel;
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
	for (var i = 0; i < devices.length; i++) {
		if (devices[i].mac === mac)
			return devices[i].name ? devices[i].name + '（' + mac + '）' : mac;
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
	var date = new Date(text);
	if (isNaN(date.getTime()))
		throw new Error(label + '格式非法');
	return date;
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
		return E('div', {}, [ E('h4', {}, [ title ]), E('p', { 'class': 'cp-muted' }, [ '（无采样）' ]) ]);

	if (decoded.kind === 'base64') {
		return E('div', {}, [
			E('h4', {}, [ title ]),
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
	return E('div', {}, [
		E('div', { 'class': 'cp-actions' }, [ E('h4', {}, title), toggle ]),
		E('p', { 'class': 'cp-muted' }, [ 'UTF-8 文本样本（' + decoded.bytes + ' 字节）。' ]),
		pre
	]);
}

function comparisonBytes(value) {
	const exact = Number(value) || 0;
	const formatted = common.formatBytes(exact);
	return formatted === exact + ' B' ? formatted : formatted + '（' + exact + ' B）';
}

function comparisonInfoText(flow, config) {
	return [
		[ '设备', deviceLabel(config, flow.device_mac) ],
		[ '协议', PROTOCOL_LABELS[flow.protocol] || flow.protocol || '—' ],
		[ 'Host 来源', HOST_SOURCE_LABELS[flow.host_source] || flow.host_source || '—' ],
		[ 'Host', flow.host || '—' ],
		[ '方法', flow.method || '—' ],
		[ '路径', flow.path || '—' ],
		[ '状态', flow.status ? String(flow.status) : '—' ],
		[ '耗时', flow.duration_ms == null ? '—' : flow.duration_ms + ' ms' ],
		[ '请求字节', comparisonBytes(flow.request_bytes) ],
		[ '响应字节', comparisonBytes(flow.response_bytes) ],
		[ '上游', flow.upstream === 'direct' ? '直连' : (flow.upstream || '—') ],
		[ '路由', flow.route_id || '—' ],
		[ '错误', flow.error || '—' ]
	].map(row => row[0] + ': ' + row[1]).join('\n');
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
	if (left.kind !== right.kind || left.bom !== right.bom) {
		const labeled = sample => `【${sampleLabel(sample)}】` + (sample.text ? '\n' + sample.text : '');
		return diffSection(title, labeled(left), labeled(right));
	}
	if (left.kind === 'empty')
		return diffSection(title, '（无采样）', '（无采样）');
	if (left.kind === 'base64')
		return diffSection(title, left.text, right.text, [ '二进制样本按 base64 文本比较。' ]);
	const prettyLeft = formatJSONSample(left.text);
	const prettyRight = left.text === right.text ? prettyLeft : formatJSONSample(right.text);
	if (prettyLeft === null || prettyRight === null)
		return diffSection(title, left.text, right.text);
	if (prettyLeft !== prettyRight || left.text === right.text)
		return diffSection(title, prettyLeft, prettyRight, [ '有效 JSON 样本已缩进后比较。' ]);
	const section = diffSection(title, left.text, right.text, [ 'JSON 格式化后无差异，按原文比较空白变化。' ]);
	section.formatOnly = true;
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

// 连续替换段中，删除行和新增行按原顺序配对，共用首个变化附近的窗口。
function alignLongLines(ops) {
	let removed = -1;
	for (let i = 0; i < ops.length; i++) {
		if (ops[i].type === 'same') {
			removed = -1;
		} else if (ops[i].type === 'del') {
			if (removed < 0)
				removed = i;
		} else if (removed >= 0 && ops[removed].type === 'del') {
			const left = ops[removed++], right = ops[i];
			const length = Math.max(left.text.length, right.text.length);
			if (length <= DIFF_LINE_CHARS)
				continue;
			let first = 0;
			while (first < length && left.text[first] === right.text[first])
				first++;
			let start = Math.max(0, Math.min(length - DIFF_LINE_CHARS, first - Math.floor(DIFF_LINE_CHARS / 2)));
			// 起点位于公共前缀，跳过残缺字符而不把末尾差异挤出窗口。
			if (start && /[\uDC00-\uDFFF]/.test(left.text[start]))
				start++;
			left.start = right.start = start;
		}
	}
}

function diffLinePreview({ text, start = 0 }) {
	if (!start && text.length <= DIFF_LINE_CHARS)
		return text;
	let end = Math.min(text.length, start + DIFF_LINE_CHARS);
	if (/[\uD800-\uDBFF]/.test(text[end - 1]))
		end--;
	return (start ? '… ' : '') + text.slice(start, end) + (end < text.length ? ' …（本行已截断）' : ' （本行开头已截断）');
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
		diffSection('基本信息', comparisonInfoText(a, config), comparisonInfoText(b, config)),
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
		var parts = [ E('h5', {}, [ title ]) ];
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

CP.views.define('flows', {
	load: function() {
		return this.fetchInitial().catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetchInitial: function() {
		return Promise.all([
			common.call('status', {}),
			common.getConfig(),
			common.call('list_flows', { offset: 0, limit: DEFAULT_LIMIT })
		]).then(function(res) {
			return {
				status: res[0],
				config: res[1].config,
				revision: res[1].revision,
				flows: (res[2] && res[2].flows) || []
			};
		});
	},

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page' });

		if (data.error) {
			dom.content(this.root, [
				E('h2', {}, 'Flows'),
				E('p', { 'class': 'cp-warn' }, [ '读取 flow 列表失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}

		this.store = { status: data.status, config: data.config, revision: data.revision };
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
		this.followButton.textContent = '暂停刷新';
		this.followButton.setAttribute('aria-pressed', 'true');
		this.followHint.textContent = `每 ${FOLLOW_SECONDS} 秒刷新首页`;
		const current = () => this.following === session && document.contains(this.root);
		const busy = () => CP.auth.loggingOut || document.hidden || this.pendingDialog?.kind === 'detail' ||
			document.querySelector('.cp-modal-body') || this.records.contains(document.activeElement);
		const schedule = () => { session.timer = setTimeout(poll, FOLLOW_SECONDS * 1000); };
		const poll = async () => {
			if (!current())
				return;
			if (this.pollPending || busy()) {
				schedule();
				return;
			}
			this.pollPending = true;
			try {
				const result = await common.call('list_flows', buildFlowQuery(this.state.filters, 0));
				if (!current())
					return;
				const rows = result.flows || [];
				if (!busy() && (rows.length !== this.state.flows.length || rows.some((row, i) => row.id !== this.state.flows[i].id))) {
					this.pruneCompareSelection(rows);
					this.state.flows = rows;
					this.state.lastCount = rows.length;
					this.drawRecords();
				}
				this.followHint.textContent = `每 ${FOLLOW_SECONDS} 秒 · 最近检查 ${new Date().toLocaleTimeString()}`;
				schedule();
			} catch (err) {
				if (current()) {
					this.stopFollowing();
					common.notifyError(err);
				}
			} finally {
				this.pollPending = false;
			}
		};
		schedule();
	},

	build: function() {
		var self = this;
		var config = this.store.config || {};
		var filters = this.state.filters;
		var devices = config.devices || [];
		var upstreams = config.upstreams || [];

		var deviceOptions = [ { value: '', label: '全部设备' } ].concat(devices.map(function(device) {
			return { value: device.mac, label: (device.name || '未命名') + '（' + device.mac + '）' };
		}));
		if (filters.device_mac && !deviceOptions.some(item => item.value === filters.device_mac))
			deviceOptions.push({ value: filters.device_mac, label: '历史设备（' + filters.device_mac + '）' });

		var upstreamNames = [ 'direct' ].concat(upstreams.map(function(upstream) { return upstream.name; }).filter(function(name) { return !!name; }));

		this.keywordFilter = common.input(filters.keyword, { name: 'keyword', placeholder: '搜索 Host 或路径', type: 'search' });
		this.methodFilter = common.input(filters.method, { name: 'method', list: 'cp-methods', placeholder: '全部方法' });
		this.protocolFilter = common.select([ { value: '', label: '全部协议' } ].concat(
			Object.entries(PROTOCOL_LABELS).map(([ value, label ]) => ({ value, label }))
		), filters.protocol, { name: 'protocol' });
		this.statusFilter = common.input(filters.status, { name: 'status', list: 'cp-statuses', placeholder: '如 404、5xx、failed' });
		this.deviceFilter = common.select(deviceOptions, filters.device_mac);
		this.hostFilter = common.input(filters.host, { name: 'host', placeholder: '例如 example.com' });
		this.upstreamFilter = common.input(filters.upstream, { 'list': 'cp-flow-upstream-list', 'placeholder': 'direct 或上游名称' });
		this.sinceFilter = common.input(filters.since, { 'type': 'datetime-local' });
		this.untilFilter = common.input(filters.until, { 'type': 'datetime-local' });
		this.limitFilter = common.select(LIMIT_OPTIONS.map(function(limit) {
			return { value: limit, label: limit + ' 条' };
		}), String(filters.limit), { name: 'limit' });

		var queryButton = common.button('查询', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() {
				var next = self.readFilters();
				return self.queryNow(next, 0);
			});
		});

		var clearButton = common.button('清空全部 Flows', { 'class': 'cbi-button-negative' }, function(ev) {
			common.press(ev.currentTarget, function() {
				return self.clearFlows();
			});
		});

		var refreshButton = common.button('刷新', { 'class': 'btn' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});
		this.followButton = common.button('自动刷新', {
			'class': 'btn', 'aria-pressed': 'false', disabled: this.state.offset > 0,
			title: this.state.offset ? '回到第一页后可开启' : '定时检查已提交条件的第一页'
		}, () => this.toggleFollow());
		this.followHint = E('span', { 'class': 'cp-muted' }, this.state.offset ? '仅首页可自动刷新' : '');

		const resetButton = common.button('重置筛选', { 'class': 'btn' }, function(ev) {
			common.press(ev.currentTarget, () => self.queryNow(defaultFilters(), 0));
		});
		const advanced = E('details', { 'class': 'cp-flow-more', open: !!(filters.device_mac || filters.host || filters.upstream || filters.since || filters.until || filters.limit !== DEFAULT_LIMIT) }, [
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
				queryButton.click();
			}
		} }, [
			E('div', { 'class': 'cp-flow-grid cp-flow-primary' }, [
				common.formRow('关键字', this.keywordFilter),
				common.formRow('请求方法', this.methodFilter),
				common.formRow('协议', this.protocolFilter),
				common.formRow('状态', this.statusFilter)
			]),
			E('div', { 'class': 'cp-flow-options' }, [ advanced, presetControls(this) ]),
			E('div', { 'class': 'cp-actions' }, [ queryButton, resetButton, refreshButton, this.followButton, this.followHint, clearButton ]),
			E('datalist', { id: 'cp-methods' }, [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS' ].map(value => E('option', { value }))),
			E('datalist', { id: 'cp-statuses' }, [
				E('option', { value: 'failed' }, '失败：4xx、5xx 或记录了错误'),
				E('option', { value: 'error' }, '仅记录了错误'),
				[ '1xx', '2xx', '3xx', '4xx', '5xx' ].map(value => E('option', { value }))
			]),
			E('datalist', { 'id': 'cp-flow-upstream-list' }, upstreamNames.map(function(name) {
				return E('option', { 'value': name });
			}))
		]);

		const snapshot = this.snapshot = E('div', { 'class': 'cp-flow-snapshot' });
		this.loadingHint = E('span', { 'class': 'cp-muted', role: 'status' });
		const statsButton = this.statsButton = common.button('全部匹配统计', { 'class': 'btn' }, async () => {
			if (this.pendingList || this.pendingStats)
				return;
			const ticket = this.pendingStats = {};
			statsButton.disabled = true;
			statsButton.textContent = '统计中…';
			try {
				const stats = await common.call('flow_stats', buildFlowQuery(this.state.filters));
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
		this.records = E('div');
		this.drawRecords();
		return [
			E('h2', {}, 'Flows'),
			E('p', { 'class': 'cp-muted' }, '在已保存的会话中查询。failed 匹配 4xx、5xx 或有错误的记录；error 只匹配有错误的记录。'),
			common.section('过滤条件', [ fields ]),
			common.section('记录', [
				E('div', { 'class': 'cp-actions' }, [ statsButton, E('span', { 'class': 'cp-muted' }, '按已提交的条件跨页汇总，数据较多时请先限定时间。') ]),
				this.loadingHint, snapshot, this.records
			])
		];
	},

	drawRecords: function() {
		const self = this;
		if (!Array.isArray(this.state.selected))
			this.state.selected = [];
		this.compareButton = null;
		this.clearCompareButton = null;
		const config = this.store.config || {};
		const oldChart = this.records.querySelector('.cp-waterfall');
		const scrollLeft = this.records.querySelector('.cp-flow-table')?.scrollLeft || 0;
		var flows = this.state.flows;
		var listNode;

		if (!flows.length) {
			listNode = E('p', { 'class': 'cp-muted' }, '没有匹配的 flow。');
		} else {
			var header = E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, '对比'),
				E('th', { 'class': 'th' }, '时间'),
				E('th', { 'class': 'th' }, '设备'),
				E('th', { 'class': 'th' }, '协议'),
				E('th', { 'class': 'th' }, 'Host 来源'),
				E('th', { 'class': 'th' }, 'Host'),
				E('th', { 'class': 'th' }, '方法 / 路径'),
				E('th', { 'class': 'th' }, '状态'),
				E('th', { 'class': 'th' }, '耗时'),
				E('th', { 'class': 'th' }, '请求 / 响应字节'),
				E('th', { 'class': 'th' }, '上游'),
				E('th', { 'class': 'th' }, '详情')
			]);

			var rows = flows.map(function(flow) {
				const selectBox = common.checkbox(self.state.selected.includes(flow.id), {
					'class': 'cp-compare-select',
					'value': flow.id,
					'aria-label': '选择对比：' + [ flow.method || '—', flow.host || '', flow.path || '', flow.id || '' ].join(' ')
				});
				selectBox.addEventListener('change', function() { self.selectCompareFlow(flow, selectBox); });
				const detailButton = common.button('详情', { 'class': 'cbi-button-action cp-flow-detail' },
					() => self.loadDetail(flow.id, detailButton));
				const group = statusGroup(flow.status);
				const tone = flow.error || group === '5xx' ? 'error' : group === '4xx' ? 'warn' : group === 'other' ? 'neutral' : 'ok';
				var statusCell = [ flow.status ? common.badge(String(flow.status), tone) : '—' ];
				if (flow.error)
					statusCell.push(E('div', { 'class': 'cp-warn' }, [ flow.error ]));

				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td cp-compare-cell' }, [ selectBox ]),
					E('td', { 'class': 'td cp-nowrap' }, [ common.formatTime(flow.started_at) ]),
					E('td', { 'class': 'td' }, [ deviceLabel(config, flow.device_mac) ]),
					E('td', { 'class': 'td' }, [ PROTOCOL_LABELS[flow.protocol] || flow.protocol || '—' ]),
					E('td', { 'class': 'td' }, [ HOST_SOURCE_LABELS[flow.host_source] || flow.host_source || '—' ]),
					E('td', { 'class': 'td' }, [ flow.host || '—' ]),
					E('td', { 'class': 'td' }, [
						E('span', { 'class': 'cp-code' }, [ flow.method || '—' ]),
						' ',
						E('span', {}, [ flow.path || '—' ])
					]),
					E('td', { 'class': 'td' }, statusCell),
					E('td', { 'class': 'td cp-nowrap' }, [ flow.duration_ms == null ? '—' : flow.duration_ms + ' ms' ]),
					E('td', { 'class': 'td cp-nowrap' }, [ common.formatBytes(flow.request_bytes) + ' / ' + common.formatBytes(flow.response_bytes) ]),
					E('td', { 'class': 'td' }, [ flow.upstream === 'direct' ? '直连' : (flow.upstream || '—') ]),
					E('td', { 'class': 'td' }, detailButton)
				]);
			});

			const stats = pageStats(flows);
			const body = E('tbody');
			const sort = common.select(PAGE_SORTS, this.state.sort, { name: 'page_sort', id: 'cp-page-sort' });
			const refreshOrder = () => {
				const key = sort.value;
				self.state.sort = key;
				const indices = flows.map((_, i) => i);
				if (key)
					indices.sort((a, b) => (flows[b][key] ?? -1) - (flows[a][key] ?? -1));
				dom.content(body, indices.map(i => rows[i]));
			};
			sort.addEventListener('change', refreshOrder);
			refreshOrder();
			const download = common.button('导出本页统计', { 'class': 'btn cp-flow-download', title: '仅导出汇总数字，不含请求内容' }, () => {
				common.downloadText('flow-page-stats.json', JSON.stringify(stats, null, 2), 'application/json');
			});
			const compare = common.button('对比所选', { 'class': 'btn' }, () => self.compareSelected());
			const clearCompare = common.button('清除选择', { 'class': 'btn' }, () => self.resetCompareSelection());
			this.compareButton = compare;
			this.clearCompareButton = clearCompare;
			listNode = [
				statsPanel(stats),
				waterfall(flows),
				E('div', { 'class': 'cp-actions cp-flow-tools' }, [
					E('label', { 'for': sort.id }, '本页排序'), sort, download, compare, clearCompare,
					E('span', { 'class': 'cp-muted cp-compare-hint' }, '勾选两条记录后对比')
				]),
				E('div', { 'class': 'cp-table-scroll cp-flow-table', tabindex: '0', role: 'region', 'aria-label': '本页会话列表' }, [
					E('table', { 'class': 'table' }, [ E('thead', {}, header), body ])
				])
			];
		}

		var start = flows.length ? this.state.offset + 1 : 0;
		var end = this.state.offset + flows.length;
		var prevButton = common.button('上一页', {
			'disabled': this.state.offset > 0 ? null : 'disabled'
		}, function(ev) {
			common.press(ev.currentTarget, function() {
				return self.queryNow(self.state.filters, Math.max(0, self.state.offset - self.state.filters.limit));
			});
		});
		var nextButton = common.button('下一页', {
			'disabled': this.state.lastCount >= this.state.filters.limit ? null : 'disabled'
		}, function(ev) {
			common.press(ev.currentTarget, function() {
				return self.queryNow(self.state.filters, self.state.offset + self.state.filters.limit);
			});
		});

		dom.content(this.records, [
			E('div', { 'class': 'cp-actions' }, [
				flows.length ? E('span', {}, `显示第 ${start}–${end} 条（本页 ${flows.length} 条）`) : null,
				prevButton, nextButton
			]),
			listNode
		]);
		const chart = this.records.querySelector('.cp-waterfall');
		const table = this.records.querySelector('.cp-flow-table');
		if (chart && oldChart)
			chart.open = oldChart.open;
		if (table && scrollLeft)
			table.scrollLeft = scrollLeft;
		this.updateCompareControls();
	},

	readFilters: function() {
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
		if (filters.since)
			parseLocalDate(filters.since, '起始时间');
		if (filters.until)
			parseLocalDate(filters.until, '结束时间');
		if (filters.since && filters.until && new Date(filters.since).getTime() > new Date(filters.until).getTime())
			throw new Error('起始时间不能晚于结束时间');
		return filters;
	},

	refresh: function() {
		return this.queryNow(this.state.filters, 0, true);
	},

	setListBusy: function(busy) {
		if (!this.records)
			return;
		this.records.setAttribute('aria-busy', String(busy));
		this.loadingHint.textContent = busy ? '正在加载新列表，当前仍显示上次结果…' : '';
		this.snapshot.hidden = busy;
		this.statsButton.disabled = busy;
		this.statsButton.textContent = '全部匹配统计';
		this.followButton.disabled = busy || this.state.offset > 0;
		this.records.querySelectorAll('.cp-compare-select, .cp-flow-detail').forEach(control => { control.disabled = busy; });
	},

	queryNow: async function(filters, offset, reloadConfig = false) {
		this.stopFollowing();
		this.pendingStats = null;
		this.setPendingDialog(null);
		this.resetCompareSelection();
		const ticket = this.pendingList = {};
		this.setListBusy(true);
		try {
			const query = buildFlowQuery(filters, offset);
			const [ result, status, config ] = await Promise.all([
				common.call('list_flows', query),
				reloadConfig && common.call('status', {}),
				reloadConfig && common.getConfig()
			]);
			if (ticket !== this.pendingList)
				return;
			if (reloadConfig)
				this.store = { status, config: config.config, revision: config.revision };
			this.state.filters = filters;
			this.state.offset = offset;
			this.state.flows = result.flows || [];
			this.state.lastCount = this.state.flows.length;
		} catch (err) {
			if (ticket !== this.pendingList)
				return;
			this.pendingList = null;
			this.setListBusy(false);
			throw common.notifyError(err);
		}
		this.pendingList = null;
		this.draw();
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

	clearFlows: function() {
		var self = this;
		return this.confirmAction('清空 Flows', '确定删除全部已记录的 flow？此操作不可恢复。', '清空', true).then(function(ok) {
			if (!ok)
				return;
			return common.call('clear_flows', {}).then(function() {
				common.notify('info', '已清空全部 flow');
				return self.queryNow(self.state.filters, 0);
			}, function(err) {
				common.notifyError(err);
			});
		});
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
		if (this.compareButton) {
			this.compareButton.textContent = '对比所选（' + count + '/' + COMPARE_LIMIT + '）';
			this.compareButton.disabled = count !== COMPARE_LIMIT || !!this.pendingList || this.pendingDialog?.kind === 'compare';
		}
		if (this.clearCompareButton)
			this.clearCompareButton.disabled = count === 0;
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
			if (flows.some(flow => !flow || typeof(flow) !== 'object'))
				throw new Error('get_flow 响应缺少 flow');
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
		common.dialog('请求对比', comparisonContent(a, b, this.store.config || {}), [ { label: '关闭', value: null } ]);
	},

	loadDetail: async function(id, button) {
		if (this.pendingList || this.pendingDialog?.id === id)
			return;
		const ticket = { kind: 'detail', id, button };
		this.setPendingDialog(ticket);
		try {
			const [ result, content ] = await Promise.all([
				common.call('get_flow', { id }),
				common.call('get_flow_content', { id }).catch(err => {
					if (err.cancelled || err.reported)
						throw err;
					return { error: common.normalizeError(err) };
				})
			]);
			if (ticket !== this.pendingDialog)
				return;
			if (!result?.flow || typeof result.flow !== 'object')
				throw new Error('get_flow 响应缺少 flow');
			this.showDetail(result.flow, content);
		} catch (err) {
			if (ticket === this.pendingDialog)
				common.notifyError(err);
		} finally {
			if (ticket === this.pendingDialog)
				this.setPendingDialog(null);
		}
	},

	showDetail: function(flow, contentResult) {
		var config = this.store.config || {};
		var basic = common.kvTable([
			[ 'Flow ID', E('span', { 'class': 'cp-code' }, [ flow.id || '—' ]) ],
			[ '开始时间', common.formatTime(flow.started_at) ],
			[ '完成时间', common.formatTime(flow.completed_at) ],
			[ '设备', deviceLabel(config, flow.device_mac) ],
			[ '协议', PROTOCOL_LABELS[flow.protocol] || flow.protocol || '—' ],
			[ 'Host 来源', HOST_SOURCE_LABELS[flow.host_source] || flow.host_source || '—' ],
			[ 'Host', flow.host || '—' ],
			[ '方法', flow.method || '—' ],
			[ '路径', E('span', { 'class': 'cp-code' }, [ flow.path || '—' ]) ],
			[ '状态', flow.status ? String(flow.status) : '—' ],
			[ '耗时', flow.duration_ms == null ? '—' : flow.duration_ms + ' ms' ],
			[ '请求字节', common.formatBytes(flow.request_bytes) ],
			[ '响应字节', common.formatBytes(flow.response_bytes) ],
			[ '上游', flow.upstream === 'direct' ? '直连' : (flow.upstream || '—') ],
			[ '路由', flow.route_id || '—' ],
			[ '错误', flow.error ? E('span', { 'class': 'cp-warn' }, [ flow.error ]) : '—' ]
		]);

		var contentNodes = [
			E('h4', {}, '基本信息'),
			basic,
			E('h4', {}, [ '请求头' ]),
			E('pre', { 'class': 'cp-pre' }, [ headerText(flow.request_headers) ]),
			E('h4', {}, [ '响应头' ]),
			E('pre', { 'class': 'cp-pre' }, [ headerText(flow.response_headers) ]),
			sampleBlock('请求正文样本', flow.request_body_sample),
			sampleBlock('响应正文样本', flow.response_body_sample)
		].concat(protocolContentBlock(this.store.status, contentResult));
		common.dialog('Flow 详情', contentNodes, [ { label: '关闭', value: null } ]);
	}
});
})(window.CaptureProxy);
