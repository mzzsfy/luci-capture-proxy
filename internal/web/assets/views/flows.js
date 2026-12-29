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
const PAGE_SORTS = [
	{ value: '', label: '最新优先' },
	{ value: 'duration_ms', label: '耗时最长' },
	{ value: 'response_bytes', label: '响应最大' },
	{ value: 'status', label: '状态码降序' }
];

function defaultFilters() {
	return { device_mac: '', host: '', upstream: '', keyword: '', method: '', protocol: '', status: '', since: '', until: '', limit: DEFAULT_LIMIT };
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
		stats.mean_ms = Number((times.reduce((sum, value) => sum + value, 0) / times.length).toFixed(1));
		stats.p95_ms = times[Math.ceil(times.length * 0.95) - 1];
	}
	return stats;
}

function statsPanel(stats) {
	const duration = value => value == null ? '—' : value + ' ms';
	const cells = [
		[ '本页请求', stats.count ], [ '失败', stats.failed ],
		[ '平均耗时', duration(stats.mean_ms) ], [ 'P95 耗时', duration(stats.p95_ms) ],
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
	var query = { offset: offset, limit: filters.limit };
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
			lastCount: data.flows.length
		};
		this.draw();
		return this.root;
	},

	draw: function() {
		dom.content(this.root, this.build());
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

		var refreshButton = common.button('刷新', {}, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});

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
			if (ev.key === 'Enter' && !ev.isComposing && ev.target.tagName === 'INPUT') {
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
			advanced,
			E('div', { 'class': 'cp-actions' }, [ queryButton, resetButton, refreshButton, clearButton ]),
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

		var flows = this.state.flows;
		var listNode;

		if (!flows.length) {
			listNode = E('p', { 'class': 'cp-muted' }, '没有匹配的 flow。');
		} else {
			var header = E('tr', { 'class': 'tr' }, [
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
				var detailButton = common.button('详情', {}, function(ev) {
					common.press(ev.currentTarget, function() {
						return self.loadDetail(flow.id);
					});
				});
				const group = statusGroup(flow.status);
				const tone = flow.error || group === '5xx' ? 'error' : group === '4xx' ? 'warn' : group === 'other' ? 'neutral' : 'ok';
				var statusCell = [ flow.status ? common.badge(String(flow.status), tone) : '—' ];
				if (flow.error)
					statusCell.push(E('div', { 'class': 'cp-warn' }, [ flow.error ]));

				return E('tr', { 'class': 'tr' }, [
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
			const download = common.button('导出本页统计', { 'class': 'btn', title: '仅导出汇总数字，不含请求内容' }, () => {
				common.downloadText('flow-page-stats.json', JSON.stringify(stats, null, 2), 'application/json');
			});
			listNode = [
				statsPanel(stats),
				waterfall(flows),
				E('div', { 'class': 'cp-actions cp-flow-tools' }, [ E('label', { 'for': sort.id }, '本页排序'), sort, download ]),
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

		return [
			E('h2', {}, 'Flows'),
			E('p', { 'class': 'cp-muted' }, '在已保存的会话中查询。failed 匹配 4xx、5xx 或有错误的记录；error 只匹配有错误的记录。'),

			common.section('过滤条件', [ fields ]),

			common.section('记录', [
				E('div', { 'class': 'cp-actions' },
					flows.length
						? [ E('span', {}, [ '显示第 ' + start + '–' + end + ' 条（本页 ' + flows.length + ' 条）' ]), ' ', prevButton, nextButton ]
						: [ prevButton, nextButton ]),
				listNode
			])
		];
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

	queryNow: function(filters, offset) {
		var self = this;
		var query;
		try {
			query = buildFlowQuery(filters, offset);
		} catch (err) {
			return Promise.reject(common.notifyError(err));
		}
		const ticket = this.pendingList = {};
		return common.call('list_flows', query).then(function(result) {
			if (ticket !== self.pendingList)
				return;
			self.state.filters = filters;
			self.state.offset = offset;
			self.state.flows = (result && result.flows) || [];
			self.state.lastCount = self.state.flows.length;
			self.draw();
		}, function(err) {
			if (ticket === self.pendingList)
				throw common.notifyError(err);
		});
	},

	refresh: function() {
		var self = this;
		var filters = this.state.filters;
		var query;
		try {
			query = buildFlowQuery(filters, 0);
		} catch (err) {
			return Promise.reject(common.notifyError(err));
		}
		const ticket = this.pendingList = {};
		return Promise.all([
			common.call('status', {}),
			common.getConfig(),
			common.call('list_flows', query)
		]).then(function(res) {
			if (ticket !== self.pendingList)
				return;
			self.store.status = res[0];
			self.store.config = res[1].config;
			self.store.revision = res[1].revision;
			self.state.filters = filters;
			self.state.offset = 0;
			self.state.flows = (res[2] && res[2].flows) || [];
			self.state.lastCount = self.state.flows.length;
			self.draw();
		}, function(err) {
			if (ticket === self.pendingList)
				throw common.notifyError(err);
		});
	},

	clearFlows: function() {
		var self = this;
		return common.confirm('清空 Flows', '确定删除全部已记录的 flow？此操作不可恢复。', '清空', true).then(function(ok) {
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

	loadDetail: function(id) {
		var self = this;
		if (this.detailLoading)
			return Promise.resolve();
		this.detailLoading = true;
		var contentPromise = common.call('get_flow_content', { id: id }).then(function(result) {
			return result || {};
		}, function(err) {
			if (err.cancelled || err.reported)
				throw err;
			return { error: common.normalizeError(err) };
		});
		return Promise.all([
			common.call('get_flow', { id: id }),
			contentPromise
		]).then(function(results) {
			var flow = results[0] && results[0].flow;
			if (!flow || typeof(flow) !== 'object')
				throw new Error('get_flow 响应缺少 flow');
			self.showDetail(flow, results[1]);
		}).then(function() {
			self.detailLoading = false;
		}, function(err) {
			self.detailLoading = false;
			throw err;
		});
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
