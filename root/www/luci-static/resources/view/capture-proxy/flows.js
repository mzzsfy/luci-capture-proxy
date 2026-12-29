'use strict';
'require view';
'require ui';
'require dom';
'require view.capture-proxy.common as common';

var DEFAULT_LIMIT = 20;
var LIMIT_OPTIONS = [ 10, 20, 50, 100 ];
var PROTOCOL_LABELS = { http1: 'HTTP/1.1', h2: 'HTTP/2', websocket: 'WebSocket' };
var HOST_SOURCE_LABELS = { fake: 'fake 映射', sni: 'TLS SNI', host: 'Host/authority', ip_san: 'IP-SAN' };
var CONTENT_DIRECTION_LABELS = { client_to_server: '客户端→源站', server_to_client: '源站→客户端' };
var CONTENT_KIND_LABELS = { event: '事件', text: '文本', binary: '二进制', close: '关闭' };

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
	if (filters.device_mac)
		query.device_mac = filters.device_mac;
	if (filters.host)
		query.host = filters.host;
	if (filters.upstream)
		query.upstream = filters.upstream;
	if (filters.since)
		query.since = parseLocalDate(filters.since, '起始时间').toISOString();
	if (filters.until)
		query.until = parseLocalDate(filters.until, '结束时间').toISOString();
	return query;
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

	return E('div', {}, [
		E('h4', {}, [ title ]),
		E('p', { 'class': 'cp-muted' }, [ 'UTF-8 文本样本（' + decoded.bytes + ' 字节）。' ]),
		E('pre', { 'class': 'cp-pre' }, [ decoded.text ])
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

return view.extend({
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
		common.ensureStyle();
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
			filters: { device_mac: '', host: '', upstream: '', since: '', until: '', limit: DEFAULT_LIMIT },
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

		this.deviceFilter = common.select(deviceOptions, filters.device_mac);
		this.hostFilter = common.input(filters.host, { 'placeholder': '例如 example.com' });
		this.upstreamFilter = common.input(filters.upstream, { 'list': 'cp-flow-upstream-list', 'placeholder': 'direct 或上游名称' });
		this.sinceFilter = common.input(filters.since, { 'type': 'datetime-local' });
		this.untilFilter = common.input(filters.until, { 'type': 'datetime-local' });
		this.limitFilter = common.select(LIMIT_OPTIONS.map(function(limit) {
			return { value: limit, label: limit + ' 条' };
		}), String(filters.limit));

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

		var filterNodes = [
			common.formRow('设备', this.deviceFilter),
			common.formRow('Host', this.hostFilter, '忽略大小写并精确匹配；服务端会规范化主机名。'),
			common.formRow('上游', this.upstreamFilter, 'direct 表示直连，或填写上游代理名称。'),
			common.formRow('起始时间', this.sinceFilter, '包含边界；按浏览器本地时间解析。'),
			common.formRow('结束时间', this.untilFilter, '不包含边界；按浏览器本地时间解析。'),
			common.formRow('每页条数', this.limitFilter),
			E('div', { 'class': 'cp-actions' }, [ queryButton, refreshButton, clearButton ]),
			E('datalist', { 'id': 'cp-flow-upstream-list' }, upstreamNames.map(function(name) {
				return E('option', { 'value': name });
			}))
		];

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
				var statusCell = [ flow.status ? String(flow.status) : '—' ];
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

			listNode = E('div', { 'class': 'cp-table-scroll' }, [
				E('table', { 'class': 'table' }, [ header ].concat(rows))
			]);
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
			E('p', {}, '只记录命中策略并完成 MITM 的 HTTP/WebSocket 请求；请求/响应正文样本与协议内容在详情中展示，并按 UTF-8/base64 安全解码。'),

			common.section('过滤条件', filterNodes),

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
		return common.call('list_flows', query).then(function(result) {
			self.state.filters = filters;
			self.state.offset = offset;
			self.state.flows = (result && result.flows) || [];
			self.state.lastCount = self.state.flows.length;
			self.draw();
		}, function(err) {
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
		return Promise.all([
			common.call('status', {}),
			common.getConfig(),
			common.call('list_flows', query)
		]).then(function(res) {
			self.store.status = res[0];
			self.store.config = res[1].config;
			self.store.revision = res[1].revision;
			self.state.filters = filters;
			self.state.offset = 0;
			self.state.flows = (res[2] && res[2].flows) || [];
			self.state.lastCount = self.state.flows.length;
			self.draw();
		}, function(err) {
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
		var content = E('div', { 'class': 'cp-scroll' }, contentNodes);

		common.dialog('Flow 详情', [ content ], [ { label: '关闭', value: null } ]);
	}
});
