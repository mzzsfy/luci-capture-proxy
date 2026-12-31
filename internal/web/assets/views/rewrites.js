'use strict';
(function(CP) {

var E = CP.dom.el;
var dom = CP.dom;
var common = CP.common;

var ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
var MATCH_MODES = [
	{ value: 'exact', label: '等于' },
	{ value: 'contains', label: '包含' },
	{ value: 'prefix', label: '前缀' },
	{ value: 'suffix', label: '后缀' },
	{ value: 'regex', label: '正则' }
];
var FIELD_MODES = MATCH_MODES.concat([
	{ value: 'exists', label: '存在' },
	{ value: 'absent', label: '缺失' }
]);
var OPS = [
	{ value: 'set', label: '覆盖' },
	{ value: 'add', label: '追加' },
	{ value: 'remove', label: '删除' }
];
var BODY_MODES = [
	{ value: '', label: '不修改正文' },
	{ value: 'replace', label: '替换正文' },
	{ value: 'json_merge', label: 'JSON 合并（RFC 7396）' },
	{ value: 'form', label: '表单字段修改' }
];
var OUTCOME_LABELS = { applied: '已应用', no_change: '无变化', skipped: '已跳过' };
var PREVIEW_FIELDS = [ 'method', 'url', 'headers', 'body', 'device_mac' ];

function trim(value) {
	return String(value === undefined || value === null ? '' : value).trim();
}

function emptyQueryMatch() {
	return { name: '', mode: 'exact', value: '', ignore_case: false };
}

function emptyHeaderMatch() {
	return { name: '', mode: 'exact', value: '', ignore_case: false };
}

function emptyQueryAction() {
	return { op: 'set', name: '', value: '' };
}

function emptyHeaderAction() {
	return { op: 'set', name: '', value: '' };
}

function emptyCookieAction() {
	return { op: 'set', name: '', value: '' };
}

function emptyFormAction() {
	return { op: 'set', name: '', value: '' };
}

function newRule(rules) {
	var ids = {};
	(rules || []).forEach(function(rule) { ids[rule.id] = true; });
	var index = 1;
	while (ids['rule-' + index])
		index++;
	return {
		id: 'rule-' + index,
		name: '',
		enabled: true,
		match: {},
		action: {}
	};
}

function copyRuleID(ruleID, rules) {
	var suffix = '-copy';
	var ids = {};
	(rules || []).forEach(function(rule) { ids[rule.id] = true; });
	for (var index = 1; index < 10000; index++) {
		var tail = index === 1 ? suffix : suffix + index;
		var base = ruleID.slice(0, 64 - tail.length);
		var candidate = base + tail;
		if (!ids[candidate])
			return candidate;
	}
	return ruleID.slice(0, 58) + '-copy999';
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

function parseHeaderLines(text) {
	var headers = {};
	common.parseLines(text).forEach(function(line) {
		var index = line.indexOf(':');
		if (index <= 0)
			throw new Error('请求头格式应为 Name: value');
		var name = line.slice(0, index).trim();
		var value = line.slice(index + 1).trim();
		if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name))
			throw new Error('请求头名称非法：' + name);
		if (!Object.prototype.hasOwnProperty.call(headers, name))
			headers[name] = [];
		headers[name].push(value);
	});
	return headers;
}

function matchSummary(match) {
	match = match || {};
	var parts = [];
	if (match.device_mac)
		parts.push('设备 ' + match.device_mac);
	if (match.host)
		parts.push('Host ' + match.host);
	if (match.methods && match.methods.length)
		parts.push('方法 ' + match.methods.join('/'));
	if (match.path && match.path.mode)
		parts.push('路径 ' + match.path.mode + (match.path.value ? ' ' + JSON.stringify(match.path.value) : ''));
	(match.query || []).forEach(function(item) {
		parts.push('查询 ' + (item.name || '?') + ' ' + item.mode + (item.value ? ' ' + JSON.stringify(item.value) : ''));
	});
	(match.headers || []).forEach(function(item) {
		parts.push('请求头 ' + (item.name || '?') + ' ' + item.mode + (item.value ? ' ' + JSON.stringify(item.value) : ''));
	});
	if (match.body && match.body.mode)
		parts.push('正文 ' + match.body.mode + (match.body.value ? ' ' + JSON.stringify(match.body.value) : ''));
	return parts.length ? parts.join('；') : '全部请求';
}

function actionSummary(action) {
	action = action || {};
	var parts = [];
	if (action.method)
		parts.push('方法→' + action.method);
	if (action.host)
		parts.push('Host→' + action.host);
	if (action.path)
		parts.push('路径→' + action.path);
	(action.query || []).forEach(function(item) {
		parts.push('查询 ' + item.op + ' ' + item.name + (item.op === 'remove' ? '' : '=' + JSON.stringify(item.value || '')));
	});
	(action.headers || []).forEach(function(item) {
		parts.push('请求头 ' + item.op + ' ' + item.name + (item.op === 'remove' ? '' : '=' + JSON.stringify(item.value || '')));
	});
	(action.cookies || []).forEach(function(item) {
		parts.push('Cookie ' + item.op + ' ' + item.name + (item.op === 'remove' ? '' : '=' + JSON.stringify(item.value || '')));
	});
	if (action.body) {
		var body = action.body;
		parts.push('正文 ' + body.mode + (body.value ? ' ' + JSON.stringify(body.value) : ''));
		(body.form || []).forEach(function(item) {
			parts.push('表单 ' + item.op + ' ' + item.name + (item.op === 'remove' ? '' : '=' + JSON.stringify(item.value || '')));
		});
	}
	return parts.length ? parts.join('；') : '未配置动作';
}

function validateEditorRule(rule, rules, isNew, originalID) {
	var id = trim(rule.id);
	if (!ID_PATTERN.test(id))
		throw new Error('规则 ID 只允许字母、数字、点、下划线和连字符，最长 64 字符');
	if (!trim(rule.name))
		throw new Error('规则名称不能为空');
	if (isNew && (rules || []).some(function(item) { return item.id === id; }))
		throw new Error('规则 ID 已存在：' + id);
	var action = rule.action || {};
	var listNames = [ ['query', '查询参数'], [ 'headers', '请求头' ], [ 'cookies', 'Cookie' ] ];
	listNames.forEach(function(pair) {
		(action[pair[0]] || []).forEach(function(item) {
			if (!trim(item.name))
				throw new Error(pair[1] + '动作缺少名称');
			if (item.op !== 'set' && item.op !== 'add' && item.op !== 'remove')
				throw new Error(pair[1] + '动作非法');
		});
	});
	if (action.body) {
		var body = action.body;
		if (body.mode === 'json_merge') {
			try {
				JSON.parse(body.value);
			} catch (_) {
				throw new Error('JSON 合并补丁不是合法 JSON');
			}
		}
		if (body.mode === 'form' && !(body.form || []).length)
			throw new Error('表单正文修改至少需要一个字段动作');
		(body.form || []).forEach(function(item) {
			if (!trim(item.name))
				throw new Error('表单动作缺少字段名称');
		});
	}
	var hasAction = !!action.method || !!action.host || !!action.path ||
		(action.query || []).length > 0 || (action.headers || []).length > 0 ||
		(action.cookies || []).length > 0 || !!action.body;
	if (!hasAction)
		throw new Error('至少需要配置一个修改动作');
	return id;
}

function previewComparisonRow(label, before, after) {
	var different = before !== after;
	return E('tr', { 'class': 'tr' + (different ? ' cp-rewrite-changed' : '') }, [
		E('th', { 'class': 'th', scope: 'row' }, [ label ]),
		E('td', { 'class': 'td cp-code' }, [ before ]),
		E('td', { 'class': 'td cp-code' }, [ after ])
	]);
}

function previewSnapshots(result) {
	var original = result.original || {};
	var forwarded = result.forwarded || {};
	var rows = [
		previewComparisonRow('方法', original.method || '—', forwarded.method || '—'),
		previewComparisonRow('URL', original.url || '—', forwarded.url || '—'),
		previewComparisonRow('Host', original.host || '—', forwarded.host || '—')
	];
	var originalHeaders = headerText(original.headers);
	var forwardedHeaders = headerText(forwarded.headers);
	var headersChanged = originalHeaders !== forwardedHeaders;
	var originalBody = String(original.body === undefined || original.body === null ? '' : original.body);
	var forwardedBody = String(forwarded.body === undefined || forwarded.body === null ? '' : forwarded.body);
	var bodyChanged = originalBody !== forwardedBody;
	var nodes = [
		E('div', { 'class': 'cp-rewrite-preview-summary' }, [
			result.modified ? common.badge('存在净修改', 'ok') : common.badge('无净修改', 'neutral'),
			result.body_modified ? common.badge('正文已修改', 'ok') : common.badge('正文未修改', 'neutral'),
			E('span', { 'class': 'cp-muted' }, '预览不访问网络，也不写入 Flow。')
		]),
		E('div', { 'class': 'cp-table-scroll' }, [
			E('table', { 'class': 'table cp-rewrite-preview-table' }, [
				E('thead', {}, [
					E('tr', { 'class': 'tr' }, [
						E('th', { 'class': 'th' }, '字段'),
						E('th', { 'class': 'th' }, '原始请求'),
						E('th', { 'class': 'th' }, '转发请求')
					])
				]),
				E('tbody', {}, rows)
			])
		]),
		E('div', { 'class': 'cp-rewrite-compare' }, [
			E('div', { 'class': 'cp-rewrite-pane' + (headersChanged ? ' cp-rewrite-changed' : '') }, [
				E('h4', {}, '原始请求头'),
				E('pre', { 'class': 'cp-pre' }, [ originalHeaders ])
			]),
			E('div', { 'class': 'cp-rewrite-pane' + (headersChanged ? ' cp-rewrite-changed' : '') }, [
				E('h4', {}, '转发请求头'),
				E('pre', { 'class': 'cp-pre' }, [ forwardedHeaders ])
			])
		]),
		E('div', { 'class': 'cp-rewrite-compare' }, [
			E('div', { 'class': 'cp-rewrite-pane' + (bodyChanged ? ' cp-rewrite-changed' : '') }, [
				E('h4', {}, '原始正文'),
				E('p', { 'class': 'cp-muted' }, [ '原始长度 ' + original.body_bytes + ' 字节' + (original.body_truncated ? '（仅展示截断预览）' : '') ]),
				E('pre', { 'class': 'cp-pre' }, [ originalBody || '（空）' ])
			]),
			E('div', { 'class': 'cp-rewrite-pane' + (bodyChanged ? ' cp-rewrite-changed' : '') }, [
				E('h4', {}, '转发正文'),
				E('p', { 'class': 'cp-muted' }, [ '转发长度 ' + forwarded.body_bytes + ' 字节' + (forwarded.body_truncated ? '（仅展示截断预览）' : '') ]),
				E('pre', { 'class': 'cp-pre' }, [ forwardedBody || '（空）' ])
			])
		])
	];
	return nodes;
}

function previewRulesNode(rules) {
	if (!rules || !rules.length)
		return E('p', { 'class': 'cp-muted' }, '没有启用的规则命中这次请求。');
	return E('div', { 'class': 'cp-table-scroll' }, [
		E('table', { 'class': 'table' }, [
			E('thead', {}, [
				E('tr', { 'class': 'tr' }, [
					E('th', { 'class': 'th' }, '规则'),
					E('th', { 'class': 'th' }, '结果'),
					E('th', { 'class': 'th' }, '说明')
				])
			]),
			E('tbody', {}, rules.map(function(rule) {
				var tone = rule.outcome === 'applied' ? 'ok' : rule.outcome === 'skipped' ? 'warn' : 'neutral';
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('div', {}, [ rule.name || '（未命名）' ]),
						E('div', { 'class': 'cp-code cp-muted' }, [ rule.id || '—' ])
					]),
					E('td', { 'class': 'td' }, [
						common.badge(OUTCOME_LABELS[rule.outcome] || rule.outcome || '—', tone)
					]),
					E('td', { 'class': 'td' }, [ rule.message || '—' ])
				]);
			}))
		])
	]);
}

CP.views.define('rewrites', {
	load: function() {
		this.saving = false;
		this.editor = null;
		this.editorFields = null;
		this.previewTicket = 0;
		return this.fetch().catch(function(err) {
			err = common.normalizeError(err);
			common.notifyError(err);
			return { error: err };
		});
	},

	fetch: common.getConfig,

	render: function(data) {
		this.root = E('div', { 'class': 'capture-proxy-page cp-rewrites-page' });
		if (data.error) {
			dom.content(this.root, [
				E('h2', {}, '请求修改'),
				E('p', { 'class': 'cp-warn' }, [ '读取配置失败：' + data.error.message ]),
				common.button('重新加载', {}, function() { window.location.reload(); })
			]);
			return this.root;
		}
		this.applyLoaded(data.config, data.revision);
		this.bindUnload();
		this.draw();
		return this.root;
	},

	applyLoaded: function(config, revision) {
		this.store = { revision: revision, config: common.clone(config) };
		this.draft = common.clone(config);
		if (!this.draft.request_modification || typeof(this.draft.request_modification) !== 'object')
			this.draft.request_modification = { enabled: false, rules: [] };
		var modification = this.draft.request_modification;
		if (!Array.isArray(modification.rules))
			modification.rules = [];
		modification.enabled = !!modification.enabled;
		this.savedSnapshot = JSON.stringify(modification);
		this.editor = null;
		this.editorFields = null;
		this.previewInputs = this.previewInputs || {
			method: 'GET',
			url: 'https://example.com/',
			headers: '',
			body: '',
			device_mac: ''
		};
		this.previewResult = null;
		this.previewError = null;
		this.previewLoading = false;
		this.previewTicket++;
	},

	bindUnload: function() {
		if (this.unloadHandler)
			return;
		var self = this;
		this.unloadHandler = function(ev) {
			if (!self.hasUnsavedChanges())
				return;
			ev.preventDefault();
			ev.returnValue = '';
			return '';
		};
		window.addEventListener('beforeunload', this.unloadHandler);
	},

	destroy: function() {
		if (this.unloadHandler)
			window.removeEventListener('beforeunload', this.unloadHandler);
		this.unloadHandler = null;
	},

	isDraftDirty: function() {
		if (!this.draft)
			return false;
		return JSON.stringify(this.draft.request_modification) !== this.savedSnapshot;
	},

	hasUnsavedChanges: function() {
		return !!this.editor || this.isDraftDirty();
	},

	draw: function() {
		if (!this.root)
			return;
		dom.content(this.root, this.build());
	},

	build: function() {
		var self = this;
		var modification = this.draft.request_modification;
		var dirty = this.hasUnsavedChanges();
		var refreshButton = common.button('刷新', { disabled: this.saving ? 'disabled' : null }, function(ev) {
			common.press(ev.currentTarget, function() { return self.refresh(); });
		});
		var saveLabel = this.saving ? '正在保存…' : '保存并应用';
		var saveButton = common.button(saveLabel, {
			'class': 'cbi-button-apply',
			disabled: this.saving ? 'disabled' : null
		}, function(ev) {
			common.press(ev.currentTarget, function() { return self.saveAll(); });
		});
		var statusLine = E('div', { 'class': 'cp-actions' }, [
			saveButton,
			refreshButton,
			dirty ? common.badge('有未保存的修改', 'warn') : common.badge('配置已同步', 'ok')
		]);
		var globalEnabled = common.checkbox(modification.enabled, {
			disabled: this.editor ? 'disabled' : null
		});
		globalEnabled.addEventListener('change', function() {
			self.draft.request_modification.enabled = !!globalEnabled.checked;
			self.draw();
		});
		var nodes = [
			E('h2', {}, '请求修改'),
			E('p', {}, '对已策略匹配并解密的普通 HTTP/1.1 与 HTTP/2 请求，按规则顺序修改方法、Host、路径、查询、请求头、Cookie 和正文。修改作用在转发给上游的请求上，客户端与源站都不可直接感知规则。'),
			E('p', { 'class': 'cp-muted' }, '修改先写入页面草稿；点击保存并应用后写入配置并热加载。离开页面前会提示未保存的修改。'),
			statusLine,
			common.section('总开关与规则顺序', [
				common.formRow('启用请求修改', globalEnabled, '总开关关闭时所有规则都不执行。WebSocket 握手不执行请求修改。'),
				E('p', { 'class': 'cp-muted' }, '规则按列表从上到下依次执行；单条规则的所有匹配条件同时满足才执行。单条规则内按方法、Host、路径、查询、请求头、Cookie、正文的固定顺序执行动作；任一动作失败时整条规则回滚，后续规则继续执行。'),
				E('p', { 'class': 'cp-muted' }, 'Host 修改会重新选择路由并连接新目标，端口保持不变；直连新目标仅支持 IPv4。正文修改仅支持普通文本/JSON/表单，上限 1 MiB；压缩正文、带声明 Trailer 的请求和 WebSocket 不修改正文。')
			]),
			this.buildRulesSection(),
			this.buildPreviewSection()
		];
		return nodes;
	},

	buildRulesSection: function() {
		var self = this;
		var rules = this.draft.request_modification.rules;
		var locked = !!this.editor || this.saving;
		var addButton = common.button('添加规则', {
			'class': 'cbi-button-add',
			disabled: locked ? 'disabled' : null
		}, function() {
			self.editor = { isNew: true, originalID: '', rule: newRule(rules) };
			self.editorFields = null;
			self.draw();
		});
		var nodes = [
			E('p', { 'class': 'cp-muted' }, '规则只影响设备策略已命中的 HTTP 请求。'),
			E('div', { 'class': 'cp-actions' }, [ addButton ])
		];
		if (this.editor)
			nodes.push(this.buildRuleEditor());
		if (!rules.length) {
			nodes.push(E('p', { 'class': 'cp-muted' }, '尚未配置请求修改规则。'));
			return common.section('请求修改规则', nodes);
		}
		var header = E('tr', { 'class': 'tr' }, [
			E('th', { 'class': 'th' }, '顺序'),
			E('th', { 'class': 'th' }, '状态'),
			E('th', { 'class': 'th' }, 'ID / 名称'),
			E('th', { 'class': 'th' }, '匹配条件'),
			E('th', { 'class': 'th' }, '修改动作'),
			E('th', { 'class': 'th' }, '操作')
		]);
		var rows = rules.map(function(rule, index) {
			var orderButton = function(label, delta, disabled) {
				return common.button(label, { disabled: disabled ? 'disabled' : null }, function() {
					if (locked)
						return;
					self.moveRule(index, delta);
				});
			};
			var editButton = common.button('编辑', { disabled: locked ? 'disabled' : null }, function() {
				if (locked)
					return;
				self.editor = { isNew: false, originalID: rule.id, rule: common.clone(rule) };
				self.editorFields = null;
				self.draw();
			});
			var toggleButton = common.button(rule.enabled ? '停用' : '启用', { disabled: locked ? 'disabled' : null }, function() {
				if (locked)
					return;
				rule.enabled = !rule.enabled;
				self.draw();
			});
			var copyButton = common.button('复制', { disabled: locked ? 'disabled' : null }, function() {
				if (locked)
					return;
				self.copyRule(index);
			});
			var deleteButton = common.button('删除', {
				'class': 'cbi-button-negative',
				disabled: locked ? 'disabled' : null
			}, function(ev) {
				if (locked)
					return;
				common.press(ev.currentTarget, function() { return self.deleteRule(index); });
			});
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ String(index + 1) ]),
				E('td', { 'class': 'td' }, [
					rule.enabled ? common.badge('启用', 'ok') : common.badge('停用', 'warn')
				]),
				E('td', { 'class': 'td' }, [
					E('div', {}, [ rule.name || '（未命名）' ]),
					E('div', { 'class': 'cp-code cp-muted' }, [ rule.id || '—' ])
				]),
				E('td', { 'class': 'td cp-rewrite-summary' }, [ matchSummary(rule.match) ]),
				E('td', { 'class': 'td cp-rewrite-summary' }, [ actionSummary(rule.action) ]),
				E('td', { 'class': 'td' }, [
					E('div', { 'class': 'cp-rewrite-actions' }, [
						orderButton('上移', -1, locked || index === 0),
						orderButton('下移', 1, locked || index === rules.length - 1),
						editButton,
						toggleButton,
						copyButton,
						deleteButton
					])
				])
			]);
		});
		nodes.push(E('div', { 'class': 'cp-table-scroll' }, [
			E('table', { 'class': 'table cp-rewrite-rules-table' }, [ header ].concat(rows))
		]));
		return common.section('请求修改规则', nodes);
	},

	buildRuleEditor: function() {
		var self = this;
		var editor = this.editor;
		var rule = editor.rule;
		rule.match = rule.match || {};
		rule.action = rule.action || {};
		var match = rule.match;
		var action = rule.action;
		var isEdit = !editor.isNew;
		var fields = this.editorFields = {
			matchQueryRows: [],
			matchHeaderRows: [],
			queryRows: [],
			headerRows: [],
			cookieRows: [],
			formRows: []
		};

		var idInput = fields.idInput = common.input(rule.id || '', isEdit
			? { disabled: 'disabled' }
			: { placeholder: '例如 rule-1' });
		var nameInput = fields.nameInput = common.input(rule.name || '', { placeholder: '规则名称' });
		var enabledInput = fields.enabledInput = common.checkbox(rule.enabled !== false);
		var deviceInput = fields.deviceInput = common.input(match.device_mac || '', { placeholder: '可选，例如 02:11:22:33:44:55' });
		var hostInput = fields.hostInput = common.input(match.host || '', { placeholder: '可选，精确、*.example.com 或 .example.com' });
		var methodsInput = fields.methodsInput = common.input((match.methods || []).join(', '), { placeholder: '可选，GET, POST' });

		var path = match.path || { mode: '', value: '', ignore_case: false };
		fields.pathMode = common.select([ { value: '', label: '不限制' } ].concat(MATCH_MODES), path.mode || '');
		fields.pathValue = common.input(path.value || '', { placeholder: '匹配值' });
		fields.pathIgnore = common.checkbox(!!path.ignore_case);
		var pathNode = E('div', { 'class': 'cp-rewrite-inline-fields' }, [
			fields.pathMode, fields.pathValue,
			E('label', { 'class': 'cp-rewrite-ignore' }, [ fields.pathIgnore, '忽略大小写' ])
		]);

		var bodyMatch = match.body || { mode: '', value: '', ignore_case: false };
		fields.matchBodyMode = common.select([ { value: '', label: '不限制' } ].concat(MATCH_MODES), bodyMatch.mode || '');
		fields.matchBodyValue = common.input(bodyMatch.value || '', { placeholder: '匹配值' });
		fields.matchBodyIgnore = common.checkbox(!!bodyMatch.ignore_case);
		var bodyMatchNode = E('div', { 'class': 'cp-rewrite-inline-fields' }, [
			fields.matchBodyMode, fields.matchBodyValue,
			E('label', { 'class': 'cp-rewrite-ignore' }, [ fields.matchBodyIgnore, '忽略大小写' ])
		]);

		var fieldModeOptions = FIELD_MODES;
		var matchQueryRows = (match.query || []).map(function(item, index) {
			var row = {
				name: common.input(item.name || '', { placeholder: '参数名' }),
				mode: common.select(fieldModeOptions, item.mode || 'exact'),
				value: common.input(item.value || '', { placeholder: '匹配值' }),
				ignore: common.checkbox(!!item.ignore_case)
			};
			fields.matchQueryRows.push(row);
			return E('div', { 'class': 'cp-rewrite-row' }, [
				row.name, row.mode, row.value,
				E('label', { 'class': 'cp-rewrite-ignore' }, [ row.ignore, '忽略大小写' ]),
				common.button('移除', {}, function() {
					self.removeEditorRow('matchQueryRows', index);
				})
			]);
		});
		var matchHeaderRows = (match.headers || []).map(function(item, index) {
			var row = {
				name: common.input(item.name || '', { placeholder: '请求头名称' }),
				mode: common.select(fieldModeOptions, item.mode || 'exact'),
				value: common.input(item.value || '', { placeholder: '匹配值' }),
				ignore: common.checkbox(!!item.ignore_case)
			};
			fields.matchHeaderRows.push(row);
			return E('div', { 'class': 'cp-rewrite-row' }, [
				row.name, row.mode, row.value,
				E('label', { 'class': 'cp-rewrite-ignore' }, [ row.ignore, '忽略大小写' ]),
				common.button('移除', {}, function() {
					self.removeEditorRow('matchHeaderRows', index);
				})
			]);
		});
		var addMatchQuery = common.button('添加查询条件', {}, function() {
			self.appendEditorRow('match.query', emptyQueryMatch());
		});
		var addMatchHeader = common.button('添加请求头条件', {}, function() {
			self.appendEditorRow('match.headers', emptyHeaderMatch());
		});

		fields.actionMethod = common.input(action.method || '', { placeholder: '可选，例如 PUT' });
		fields.actionHost = common.input(action.host || '', { placeholder: '可选，新 Host（不能带端口）' });
		fields.actionPath = common.input(action.path || '', { placeholder: '可选，必须以 / 开头，不含查询' });

		var actionRow = function(list, fieldsList, kind, index) {
			var item = list[index];
			var row = {
				op: common.select(OPS, item.op || 'set'),
				name: common.input(item.name || '', { placeholder: '名称' }),
				value: common.input(item.value || '', { placeholder: '值' })
			};
			fieldsList.push(row);
			return E('div', { 'class': 'cp-rewrite-row' }, [
				row.op, row.name, row.value,
				common.button('移除', {}, function() { self.removeEditorRow(kind, index); })
			]);
		};
		var queryRows = (action.query || []).map(function(_, index) {
			return actionRow(action.query, fields.queryRows, 'queryRows', index);
		});
		var headerRows = (action.headers || []).map(function(_, index) {
			return actionRow(action.headers, fields.headerRows, 'headerRows', index);
		});
		var cookieRows = (action.cookies || []).map(function(_, index) {
			return actionRow(action.cookies, fields.cookieRows, 'cookieRows', index);
		});
		var appendAction = function(label, listName, factory) {
			return common.button(label, {}, function() {
				self.readEditor();
				var target = self.editor.rule.action;
				if (listName === 'form') {
					target.body = target.body || { mode: 'form', form: [] };
					target.body.form = target.body.form || [];
					target.body.form.push(factory());
				} else {
					target[listName] = target[listName] || [];
					target[listName].push(factory());
				}
				self.draw();
			});
		};
		var addQuery = appendAction('添加查询动作', 'query', emptyQueryAction);
		var addHeader = appendAction('添加请求头动作', 'headers', emptyHeaderAction);
		var addCookie = appendAction('添加 Cookie 动作', 'cookies', emptyCookieAction);
		var addForm = appendAction('添加表单字段', 'form', emptyFormAction);

		var body = action.body;
		var bodyMode = body && body.mode ? body.mode : '';
		var bodyModeSelect = fields.bodyMode = common.select(BODY_MODES, bodyMode);
		var bodyFields = [];
		var formRows = [];
		var bodyValue = null;
		var bodyContentType = null;
		if (bodyMode === 'replace' || bodyMode === 'json_merge') {
			bodyValue = fields.bodyValue = common.textarea(body ? body.value || '' : '', {
				placeholder: bodyMode === 'json_merge' ? 'JSON Merge Patch 文本' : '替换后的正文'
			}, 5);
			if (bodyMode === 'replace')
				bodyContentType = fields.bodyContentType = common.input(body ? body.content_type || '' : '', { placeholder: '可选，文本类 Content-Type，例如 text/plain' });
			bodyFields.push(common.formRow(bodyMode === 'json_merge' ? 'JSON 合并补丁' : '替换正文', bodyValue,
				bodyMode === 'json_merge'
					? '使用 RFC 7396 JSON Merge Patch；传入的正文必须是 JSON。'
					: '可清空正文；不能替换二进制或压缩正文。'));
			if (bodyContentType)
				bodyFields.push(common.formRow('Content-Type', bodyContentType, '不填沿用请求原有类型；只能使用文本类、JSON 或表单类型。'));
		} else if (bodyMode === 'form') {
			bodyContentType = fields.bodyContentType = common.input(body ? body.content_type || '' : '', { placeholder: '可选，application/x-www-form-urlencoded' });
			formRows = ((body && body.form) || []).map(function(_, index) {
				return actionRow(body.form, fields.formRows, 'formRows', index);
			});
			bodyFields.push(common.formRow('Content-Type', bodyContentType, '不填沿用请求原有表单类型。'));
			bodyFields.push(E('div', { 'class': 'cp-rewrite-field-group' }, [
				E('div', { 'class': 'cp-rewrite-group-head' }, [ E('h4', {}, '表单字段动作'), addForm ]),
				formRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, formRows) : E('p', { 'class': 'cp-muted' }, '尚未配置表单字段。')
			]));
		}
		bodyModeSelect.addEventListener('change', function() {
			var previous = self.editor.rule.action.body;
			self.readEditor();
			var next = bodyModeSelect.value;
			if (!next) {
				delete self.editor.rule.action.body;
			} else if (next === 'form') {
				var form = previous && previous.mode === 'form' ? previous.form : [];
				self.editor.rule.action.body = { mode: 'form', form: form || [emptyFormAction()] };
			} else if (next === 'json_merge') {
				self.editor.rule.action.body = {
					mode: 'json_merge',
					value: previous && availableBodyValue(previous) ? previous.value : '{}',
					content_type: previous && previous.content_type ? previous.content_type : ''
				};
			} else {
				self.editor.rule.action.body = {
					mode: 'replace',
					value: previous && availableBodyValue(previous) ? previous.value : '',
					content_type: previous && previous.content_type ? previous.content_type : ''
				};
			}
			self.draw();
		});

		var applyButton = common.button('应用到草稿', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() {
				self.commitEditor();
				self.draw();
			});
		});
		var cancelButton = common.button('取消', {}, function() {
			self.editor = null;
			self.editorFields = null;
			self.draw();
		});

		var node = E('div', { 'class': 'cp-inline cp-rewrite-editor' }, [
			E('h3', {}, isEdit ? '编辑请求修改规则' : '添加请求修改规则'),
			E('p', { 'class': 'cp-muted' }, '编辑完成后先“应用到草稿”，再点击页面上方“保存并应用”。编辑期间列表操作暂时锁定。'),
			common.formRow('ID', idInput, isEdit ? 'ID 创建后不可修改。' : '字母、数字、点、下划线和连字符，最长 64 字符。'),
			common.formRow('名称', nameInput, '仅用于管理界面和 Flow 规则结果展示。'),
			common.formRow('启用', enabledInput, '停用后规则保留但不会执行。'),
			E('h4', {}, '匹配条件'),
			common.formRow('设备 MAC', deviceInput, '留空表示任意设备。'),
			common.formRow('Host', hostInput, '匹配当前请求 Host；支持精确、*.example.com 通配（不含 apex）和 .example.com 后缀。'),
			common.formRow('方法', methodsInput, '逗号或空白分隔，留空表示任意方法。'),
			common.formRow('路径', pathNode, '文本条件；exact/contains/prefix/suffix/regex。'),
			common.formRow('查询条件', E('div', { 'class': 'cp-rewrite-field-group' }, [
				matchQueryRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, matchQueryRows) : E('p', { 'class': 'cp-muted' }, '未添加查询条件。'),
				E('div', { 'class': 'cp-actions' }, [ addMatchQuery ])
			]), '所有查询条件同时满足；支持存在/缺失匹配。'),
			common.formRow('请求头条件', E('div', { 'class': 'cp-rewrite-field-group' }, [
				matchHeaderRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, matchHeaderRows) : E('p', { 'class': 'cp-muted' }, '未添加请求头条件。'),
				E('div', { 'class': 'cp-actions' }, [ addMatchHeader ])
			]), 'Host、Content-Length 和 Transfer-Encoding 不能作为普通请求头条件。'),
			common.formRow('正文条件', bodyMatchNode, '文本匹配；仅当其他条件都满足时才读取正文。'),
			E('h4', {}, '修改动作'),
			common.formRow('方法', fields.actionMethod, '留空表示不修改方法。'),
			common.formRow('Host', fields.actionHost, '留空表示不修改 Host；目标不能带端口，端口保持原连接端口。'),
			common.formRow('路径', fields.actionPath, '留空表示不修改路径；必须以 / 开头且不含 ? 或 #。'),
			common.formRow('查询参数动作', E('div', { 'class': 'cp-rewrite-field-group' }, [
				queryRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, queryRows) : E('p', { 'class': 'cp-muted' }, '未添加查询动作。'),
				E('div', { 'class': 'cp-actions' }, [ addQuery ])
			]), '按顺序覆盖、追加或删除同名参数；删除时忽略值。'),
			common.formRow('请求头动作', E('div', { 'class': 'cp-rewrite-field-group' }, [
				headerRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, headerRows) : E('p', { 'class': 'cp-muted' }, '未添加请求头动作。'),
				E('div', { 'class': 'cp-actions' }, [ addHeader ])
			]), 'Host、Content-Length、Transfer-Encoding、Connection、Content-Encoding 等由代理管理，不能作为普通请求头修改。'),
			common.formRow('Cookie 动作', E('div', { 'class': 'cp-rewrite-field-group' }, [
				cookieRows.length ? E('div', { 'class': 'cp-rewrite-rows' }, cookieRows) : E('p', { 'class': 'cp-muted' }, '未添加 Cookie 动作。'),
				E('div', { 'class': 'cp-actions' }, [ addCookie ])
			]), '只修改指定 Cookie，其他 Cookie 保留；值不能包含未转义分隔符或控制字符。'),
			common.formRow('正文动作', bodyModeSelect, '替换支持文本；JSON 合并使用 RFC 7396；表单修改仅支持 application/x-www-form-urlencoded。'),
			bodyFields,
			E('div', { 'class': 'cp-actions' }, [ applyButton, cancelButton ])
		]);
		return node;
	},

	removeEditorRow: function(kind, index) {
		this.readEditor();
		var rule = this.editor.rule;
		var list;
		if (kind === 'matchQueryRows')
			list = rule.match.query || [];
		else if (kind === 'matchHeaderRows')
			list = rule.match.headers || [];
		else if (kind === 'queryRows')
			list = rule.action.query || [];
		else if (kind === 'headerRows')
			list = rule.action.headers || [];
		else if (kind === 'cookieRows')
			list = rule.action.cookies || [];
		else if (kind === 'formRows')
			list = (rule.action.body && rule.action.body.form) || [];
		if (list && index >= 0 && index < list.length)
			list.splice(index, 1);
		this.draw();
	},

	appendEditorRow: function(pathName, row) {
		this.readEditor();
		var rule = this.editor.rule;
		var parts = pathName.split('.');
		var target = rule;
		parts.forEach(function(part) {
			if (!target[part])
				target[part] = part === 'query' || part === 'headers' ? [] : {};
			target = target[part];
		});
		target.push(row);
		this.draw();
	},

	readEditor: function() {
		if (!this.editor || !this.editorFields)
			return this.editor ? this.editor.rule : null;
		var fields = this.editorFields;
		var rule = this.editor.rule;
		rule.id = trim(fields.idInput.value);
		rule.name = trim(fields.nameInput.value);
		rule.enabled = !!fields.enabledInput.checked;
		rule.match = rule.match || {};
		var match = rule.match;
		match.device_mac = trim(fields.deviceInput.value);
		if (match.device_mac)
			rule.match.device_mac = match.device_mac;
		else
			delete rule.match.device_mac;
		match.host = trim(fields.hostInput.value);
		if (!match.host)
			delete rule.match.host;
		match.methods = trim(fields.methodsInput.value).split(/[\s,]+/).map(function(item) {
			return item.trim().toUpperCase();
		}).filter(Boolean);
		if (!match.methods.length)
			delete rule.match.methods;
		var pathMode = fields.pathMode.value;
		if (!pathMode)
			delete match.path;
		else
			match.path = {
				mode: pathMode,
				value: fields.pathValue.value,
				ignore_case: !!fields.pathIgnore.checked
			};
		match.query = fields.matchQueryRows.map(function(row) {
			var item = {
				name: trim(row.name.value),
				mode: row.mode.value,
				value: row.value.value,
				ignore_case: !!row.ignore.checked
			};
			if (item.mode === 'exists' || item.mode === 'absent')
				item.value = '';
			return item;
		}).filter(function(item) {
			return item.name || item.value || item.mode === 'exists' || item.mode === 'absent';
		});
		if (!match.query.length)
			delete match.query;
		match.headers = fields.matchHeaderRows.map(function(row) {
			var item = {
				name: trim(row.name.value),
				mode: row.mode.value,
				value: row.value.value,
				ignore_case: !!row.ignore.checked
			};
			if (item.mode === 'exists' || item.mode === 'absent')
				item.value = '';
			return item;
		}).filter(function(item) {
			return item.name || item.value || item.mode === 'exists' || item.mode === 'absent';
		});
		if (!match.headers.length)
			delete match.headers;
		var matchBodyMode = fields.matchBodyMode.value;
		if (!matchBodyMode)
			delete match.body;
		else
			match.body = {
				mode: matchBodyMode,
				value: fields.matchBodyValue.value,
				ignore_case: !!fields.matchBodyIgnore.checked
			};

		rule.action = rule.action || {};
		var action = rule.action;
		var actionMethod = trim(fields.actionMethod.value).toUpperCase();
		if (actionMethod)
			action.method = actionMethod;
		else
			delete action.method;
		var actionHost = trim(fields.actionHost.value);
		if (actionHost)
			action.host = actionHost;
		else
			delete action.host;
		var actionPath = trim(fields.actionPath.value);
		if (actionPath)
			action.path = actionPath;
		else
			delete action.path;
		var readActions = function(rows, removeValue) {
			return rows.map(function(row) {
				var item = { op: row.op.value, name: trim(row.name.value), value: row.value.value };
				if (item.op === 'remove' || removeValue)
					item.value = '';
				return item;
			}).filter(function(item) {
				return item.name || item.value || (removeValue ? false : item.op !== 'set');
			});
		};
		action.query = readActions(fields.queryRows, false);
		if (!action.query.length)
			delete action.query;
		action.headers = readActions(fields.headerRows, false);
		if (!action.headers.length)
			delete action.headers;
		action.cookies = readActions(fields.cookieRows, false);
		if (!action.cookies.length)
			delete action.cookies;
		var bodyMode = fields.bodyMode.value;
		if (!bodyMode) {
			delete action.body;
		} else if (bodyMode === 'form') {
			var form = readActions(fields.formRows, true);
			action.body = { mode: 'form', form: form };
			var contentType = fields.bodyContentType ? trim(fields.bodyContentType.value) : '';
			if (contentType)
				action.body.content_type = contentType;
		} else {
			action.body = {
				mode: bodyMode,
				value: fields.bodyValue ? fields.bodyValue.value : ''
			};
			var bodyType = fields.bodyContentType ? trim(fields.bodyContentType.value) : '';
			if (bodyType)
				action.body.content_type = bodyType;
		}
		return rule;
	},

	commitEditor: function() {
		if (!this.editor)
			return null;
		var rule = this.readEditor();
		var rules = this.draft.request_modification.rules;
		var id = validateEditorRule(rule, rules, this.editor.isNew, this.editor.originalID);
		var saved = common.clone(rule);
		saved.id = id;
		if (this.editor.isNew) {
			rules.push(saved);
		} else {
			var index = rules.findIndex(function(item) { return item.id === this.editor.originalID; }, this);
			if (index < 0)
				throw new Error('正在编辑的规则已不存在，请刷新配置');
			rules[index] = saved;
		}
		this.editor = null;
		this.editorFields = null;
		return saved;
	},

	moveRule: function(index, delta) {
		var rules = this.draft.request_modification.rules;
		var target = index + delta;
		if (target < 0 || target >= rules.length)
			return;
		var item = rules[index];
		rules[index] = rules[target];
		rules[target] = item;
		this.draw();
	},

	copyRule: function(index) {
		var rules = this.draft.request_modification.rules;
		var source = rules[index];
		var copy = common.clone(source);
		copy.id = copyRuleID(source.id, rules);
		copy.name = (source.name || source.id) + ' 副本';
		copy.enabled = false;
		rules.splice(index + 1, 0, copy);
		this.draw();
	},

	deleteRule: function(index) {
		var self = this;
		var rules = this.draft.request_modification.rules;
		var rule = rules[index];
		if (!rule)
			return Promise.resolve();
		return common.confirm('删除请求修改规则', '确定删除规则 ' + (rule.name || rule.id) + '（' + rule.id + '）？删除后仍需点击“保存并应用”才会生效。', '删除', true).then(function(ok) {
			if (!ok)
				return;
			var current = self.draft.request_modification.rules;
			var currentIndex = current.findIndex(function(item) { return item.id === rule.id; });
			if (currentIndex >= 0)
				current.splice(currentIndex, 1);
			self.draw();
		});
	},

	refresh: function() {
		var self = this;
		if (!this.hasUnsavedChanges())
			return this.reload();
		return common.confirm('放弃未保存的修改', '当前页面有未保存的请求修改规则，刷新会丢弃这些修改。', '放弃并刷新', true).then(function(ok) {
			if (!ok)
				return;
			return self.reload();
		});
	},

	reload: function() {
		var self = this;
		return common.getConfig().then(function(data) {
			self.applyLoaded(data.config, data.revision);
			self.draw();
		}, function(err) {
			throw common.notifyError(err);
		});
	},

	saveAll: function() {
		var self = this;
		if (this.saving)
			return Promise.resolve();
		if (this.editor)
			this.commitEditor();
		var candidate = common.clone(this.draft);
		this.saving = true;
		this.draw();
		return common.saveConfig(this.store, candidate, {
			successMessage: '请求修改规则已保存并应用',
			onApplied: function(result) {
				self.saving = false;
				if (result && result.config)
					self.applyLoaded(result.config, result.revision);
				self.draw();
			},
			onConflictReload: function(fresh) {
				self.saving = false;
				self.applyLoaded(fresh.config, fresh.revision);
				return Promise.resolve();
			}
		}).catch(function(err) {
			self.saving = false;
			self.draw();
			throw err;
		});
	},

	buildPreviewSection: function() {
		var self = this;
		var inputs = this.previewInputs;
		var methodInput = common.input(inputs.method || 'GET', { placeholder: 'GET、POST 等' });
		var urlInput = common.input(inputs.url || '', { placeholder: 'https://example.com/path?x=1' });
		var headerInput = common.textarea(inputs.headers || '', { placeholder: '每行一个请求头，例如：\nX-Test: abc\nAccept: application/json' }, 4);
		var bodyInput = common.textarea(inputs.body || '', { placeholder: '请求正文；可选，仅用于预览' }, 5);
		var macInput = common.input(inputs.device_mac || '', { placeholder: '可选，例如 02:11:22:33:44:55' });
		var bind = function(field, node) {
			var update = function() { self.previewInputs[field] = node.value; };
			node.addEventListener('input', update);
			node.addEventListener('change', update);
		};
		PREVIEW_FIELDS.forEach(function(field, index) {
			bind(field, [ methodInput, urlInput, headerInput, bodyInput, macInput ][index]);
		});
		var previewButton = common.button('测试规则', { 'class': 'cbi-button-apply' }, function(ev) {
			common.press(ev.currentTarget, function() { return self.runPreview(); });
		});
		var clearButton = common.button('清空结果', {}, function() {
			self.previewResult = null;
			self.previewError = null;
			self.draw();
		});
		var nodes = [
			E('p', { 'class': 'cp-muted' }, '预览只使用当前草稿规则在内存中计算，不访问网络、不修改配置、不写入 Flow。预览忽略总开关，因此总开关关闭时也会测试已启用的规则。'),
			common.formRow('方法', methodInput, '留空按 GET 处理。'),
			common.formRow('URL', urlInput, '必须带 http 或 https 主机；仅用于构造匹配请求。'),
			common.formRow('请求头', headerInput, '支持重复请求头；Host、Content-Length、Transfer-Encoding 由请求行和正文自动决定，输入会被忽略。'),
			common.formRow('正文', bodyInput, '正文会按当前请求规则匹配和修改；预览最多展示 128 KiB。'),
			common.formRow('设备 MAC', macInput, '用于设备条件匹配；留空表示任意设备。'),
			E('div', { 'class': 'cp-actions' }, [ previewButton, clearButton ])
		];
		if (this.previewLoading) {
			nodes.push(E('p', { role: 'status' }, '正在执行预览…'));
		} else if (this.previewError) {
			nodes.push(E('p', { 'class': 'cp-warn', role: 'alert' }, '预览失败：' + this.previewError));
		} else if (this.previewResult) {
			nodes = nodes.concat(previewSnapshots(this.previewResult));
			nodes.push(E('h4', {}, '规则执行结果'));
			nodes.push(previewRulesNode(this.previewResult.rules));
		} else {
			nodes.push(E('p', { 'class': 'cp-muted' }, '尚未测试。'));
		}
		return common.section('测试预览', nodes);
	},

	previewRequestModification: function() {
		var modification = common.clone(this.draft.request_modification);
		if (!Array.isArray(modification.rules))
			modification.rules = [];
		if (this.editor) {
			this.readEditor();
			var rule = common.clone(this.editor.rule);
			if (this.editor.isNew) {
				modification.rules.push(rule);
			} else {
				var index = modification.rules.findIndex(function(item) {
					return item.id === this.editor.originalID;
				}, this);
				if (index >= 0)
					modification.rules[index] = rule;
				else
					modification.rules.push(rule);
			}
		}
		return modification;
	},

	runPreview: function() {
		var self = this;
		this.previewResult = null;
		this.previewError = null;
		var inputs = this.previewInputs;
		inputs.method = trim(inputs.method) || 'GET';
		inputs.url = trim(inputs.url);
		inputs.device_mac = trim(inputs.device_mac);
		var headers;
		try {
			if (!/^https?:\/\/[^\s/?#]+/i.test(inputs.url))
				throw new Error('URL 必须是带主机的 http 或 https 地址');
			if (inputs.device_mac)
				inputs.device_mac = common.validateMAC(inputs.device_mac);
			headers = parseHeaderLines(inputs.headers);
		} catch (err) {
			this.previewError = err.message;
			this.draw();
			return Promise.resolve();
		}
		var ticket = ++this.previewTicket;
		this.previewLoading = true;
		this.draw();
		return common.call('preview_request_rules', {
			request_modification: this.previewRequestModification(),
			method: inputs.method,
			url: inputs.url,
			headers: headers,
			body: inputs.body,
			device_mac: inputs.device_mac
		}).then(function(result) {
			if (ticket !== self.previewTicket)
				return;
			self.previewLoading = false;
			self.previewResult = result;
			self.previewError = null;
			self.draw();
		}, function(err) {
			if (ticket !== self.previewTicket)
				return;
			err = common.normalizeError(err);
			self.previewLoading = false;
			self.previewError = err.message;
			self.draw();
			common.notifyError(err);
		});
	}
});

function availableBodyValue(body) {
	return body && (body.mode === 'replace' || body.mode === 'json_merge') && typeof(body.value) === 'string';
}

})(window.CaptureProxy);
