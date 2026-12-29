// 测试用最小 DOM：只实现独立 Web 运行时与视图实际使用的接口。

const ELEMENT_NODE = 1;
const TEXT_NODE = 3;

class FakeClassList {
	constructor(element) {
		this.element = element;
	}

	names() {
		return this.element.className ? this.element.className.split(/\s+/).filter(Boolean) : [];
	}

	add(...names) {
		const set = new Set(this.names());
		names.forEach(function(name) { set.add(name); });
		this.element.className = Array.from(set).join(' ');
	}

	remove(...names) {
		const set = new Set(this.names());
		names.forEach(function(name) { set.delete(name); });
		this.element.className = Array.from(set).join(' ');
	}

	contains(name) {
		return this.names().indexOf(name) >= 0;
	}
}

class FakeTextNode {
	constructor(text, document) {
		this.nodeType = TEXT_NODE;
		this.ownerDocument = document;
		this.parentNode = null;
		this.textContent = String(text);
		this.data = this.textContent;
	}
}

class FakeElement {
	constructor(tagName, document) {
		this.nodeType = ELEMENT_NODE;
		this.ownerDocument = document;
		this.tagName = String(tagName).toUpperCase();
		this.localName = String(tagName).toLowerCase();
		this.childNodes = [];
		this.parentNode = null;
		this._attrs = new Map();
		this._value = undefined;
		this._listeners = new Map();
		this.style = {};
		this.classList = new FakeClassList(this);
		Object.defineProperty(this, 'innerHTML', {
			enumerable: true,
			get: function() { return ''; },
			set: function() { throw new Error('innerHTML 不应被使用'); }
		});

		const self = this;
		[
			[ 'checked', 'checked' ],
			[ 'selected', 'selected' ],
			[ 'disabled', 'disabled' ],
			[ 'readOnly', 'readonly' ],
			[ 'required', 'required' ],
			[ 'multiple', 'multiple' ],
			[ 'autofocus', 'autofocus' ],
			[ 'hidden', 'hidden' ]
		].forEach(function(pair) {
			Object.defineProperty(self, pair[0], {
				enumerable: true,
				get: function() { return self.hasAttribute(pair[1]); },
				set: function(value) {
					if (value)
						self.setAttribute(pair[1], '');
					else
						self.removeAttribute(pair[1]);
				}
			});
		});
	}

	get tag() {
		return this.localName;
	}

	get className() {
		return this._attrs.has('class') ? this._attrs.get('class') : '';
	}

	set className(value) {
		this._attrs.set('class', String(value));
	}

	get id() {
		return this._attrs.has('id') ? this._attrs.get('id') : '';
	}

	set id(value) {
		this._attrs.set('id', String(value));
	}

	get value() {
		if (this._value !== undefined)
			return this._value;
		if (this.localName === 'textarea')
			return this.textContent;
		if (this.localName === 'select') {
			const options = this.querySelectorAll('option');
			if (!options.length)
				return '';
			const selected = options.find(function(option) { return option.hasAttribute('selected'); });
			return (selected || options[0]).value;
		}
		return '';
	}

	set value(value) {
		this._value = String(value);
	}

	get textContent() {
		return this.childNodes.map(function(node) { return node.textContent; }).join('');
	}

	set textContent(value) {
		this.childNodes.forEach(function(node) { node.parentNode = null; });
		this.childNodes = [];
		if (value !== undefined && value !== null && String(value) !== '') {
			const text = this.ownerDocument.createTextNode(String(value));
			text.parentNode = this;
			this.childNodes.push(text);
		}
	}

	get firstChild() {
		return this.childNodes.length ? this.childNodes[0] : null;
	}

	appendChild(child) {
		if (!child)
			return child;
		if (child.parentNode)
			child.parentNode.removeChild(child);
		child.parentNode = this;
		this.childNodes.push(child);
		return child;
	}

	removeChild(child) {
		const index = this.childNodes.indexOf(child);
		if (index < 0)
			throw new Error('removeChild: 子节点不存在');
		this.childNodes.splice(index, 1);
		child.parentNode = null;
		return child;
	}

	setAttribute(name, value) {
		this._attrs.set(String(name).toLowerCase(), String(value));
	}

	getAttribute(name) {
		const key = String(name).toLowerCase();
		return this._attrs.has(key) ? this._attrs.get(key) : null;
	}

	hasAttribute(name) {
		return this._attrs.has(String(name).toLowerCase());
	}

	removeAttribute(name) {
		this._attrs.delete(String(name).toLowerCase());
	}

	addEventListener(type, listener, options) {
		if (typeof(listener) !== 'function')
			return;
		const list = this._listeners.get(type) || [];
		list.push({ listener: listener, capture: !!(options === true || (options && options.capture)) });
		this._listeners.set(type, list);
	}

	removeEventListener(type, listener) {
		const list = this._listeners.get(type);
		if (!list)
			return;
		const remaining = list.filter(function(entry) { return entry.listener !== listener; });
		if (remaining.length)
			this._listeners.set(type, remaining);
		else
			this._listeners.delete(type);
	}

	dispatch(type, event) {
		const listeners = (this._listeners.get(type) || []).slice();
		listeners.forEach(function(entry) { entry.listener.call(this, event); }, this);
	}

	querySelectorAll(selector) {
		const out = [];
		this.childNodes.forEach(function(child) {
			if (child.nodeType !== ELEMENT_NODE)
				return;
			if (matchesSelector(child, selector))
				out.push(child);
			out.push.apply(out, child.querySelectorAll(selector));
		});
		return out;
	}

	querySelector(selector) {
		const all = this.querySelectorAll(selector);
		return all.length ? all[0] : null;
	}

	contains(node) {
		if (!node)
			return false;
		if (node === this)
			return true;
		return this.childNodes.some(function(child) {
			return child.nodeType === ELEMENT_NODE && child.contains(node);
		});
	}

	focus() {
		this.ownerDocument.activeElement = this;
	}

	select() {
		this.ownerDocument.selection = this.value;
	}
}

class FakeDocument {
	constructor() {
		this.nodeType = 9;
		this.readyState = 'complete';
		this.title = '';
		this._listeners = new Map();
		this.documentElement = new FakeElement('html', this);
		this.body = new FakeElement('body', this);
		this.documentElement.appendChild(this.body);
		this.activeElement = this.body;
	}

	createElement(tagName) {
		return new FakeElement(tagName, this);
	}

	createTextNode(text) {
		return new FakeTextNode(text, this);
	}

	getElementById(id) {
		return this.querySelector('#' + id);
	}

	querySelectorAll(selector) {
		const out = [];
		if (matchesSelector(this.documentElement, selector))
			out.push(this.documentElement);
		out.push.apply(out, this.documentElement.querySelectorAll(selector));
		return out;
	}

	querySelector(selector) {
		const all = this.querySelectorAll(selector);
		return all.length ? all[0] : null;
	}

	addEventListener(type, listener, options) {
		if (typeof(listener) !== 'function')
			return;
		const list = this._listeners.get(type) || [];
		list.push({ listener: listener, capture: !!(options === true || (options && options.capture)) });
		this._listeners.set(type, list);
	}

	removeEventListener(type, listener) {
		const list = this._listeners.get(type);
		if (!list)
			return;
		const remaining = list.filter(function(entry) { return entry.listener !== listener; });
		if (remaining.length)
			this._listeners.set(type, remaining);
		else
			this._listeners.delete(type);
	}

	contains(node) {
		if (!node)
			return false;
		if (node === this || node === this.documentElement || node === this.body)
			return true;
		return this.body.contains(node);
	}

	dispatch(type, event) {
		const listeners = (this._listeners.get(type) || []).slice();
		listeners.forEach(function(entry) { entry.listener.call(this, event); }, this);
	}
}

function matchesSelector(element, selector) {
	return String(selector).split(',').some(function(part) {
		return matchesCompound(element, part.trim());
	});
}

function matchesCompound(element, selector) {
	if (!selector)
		return false;
	let rest = selector;
	const nots = [];
	rest = rest.replace(/:not\(([^)]*)\)/g, function(_, inner) {
		nots.push(inner.trim());
		return '';
	});
	const attrs = [];
	rest = rest.replace(/\[\s*([^\]=~^$*|]+?)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\s*\]/g, function(_, name, dq, sq, bare) {
		attrs.push({
			name: name.trim().toLowerCase(),
			value: dq !== undefined ? dq : (sq !== undefined ? sq : bare)
		});
		return '';
	});

	let tag = null;
	const ids = [];
	const classes = [];
	const token = /([a-zA-Z][a-zA-Z0-9-]*)|#([a-zA-Z0-9_-]+)|\.([a-zA-Z0-9_-]+)/g;
	let match;
	while ((match = token.exec(rest)) !== null) {
		if (match[1]) {
			if (tag === null)
				tag = match[1].toLowerCase();
		} else if (match[2]) {
			ids.push(match[2]);
		} else if (match[3]) {
			classes.push(match[3]);
		}
	}

	if (tag && element.localName !== tag)
		return false;
	if (ids.some(function(id) { return element.getAttribute('id') !== id; }))
		return false;
	if (classes.some(function(name) { return !element.classList.contains(name); }))
		return false;
	for (const attr of attrs) {
		if (!element.hasAttribute(attr.name))
			return false;
		if (attr.value !== undefined && element.getAttribute(attr.name) !== attr.value)
			return false;
	}
	for (const not of nots) {
		if (matchesSelector(element, not))
			return false;
	}
	return true;
}

export function createDocument() {
	return new FakeDocument();
}

export function createTimers() {
	let nextId = 1;
	const tasks = new Map();
	return {
		setTimeout(fn, delay) {
			const id = nextId++;
			tasks.set(id, { fn: fn, delay: Number(delay) || 0 });
			return id;
		},
		clearTimeout(id) {
			tasks.delete(id);
		},
		pending() {
			return Array.from(tasks.entries()).map(function(entry) {
				return { id: entry[0], delay: entry[1].delay };
			});
		},
		runAll() {
			const entries = Array.from(tasks.values());
			tasks.clear();
			entries.forEach(function(task) { task.fn(); });
		},
		runNext() {
			const first = tasks.entries().next();
			if (first.done)
				return false;
			tasks.delete(first.value[0]);
			first.value[1].fn();
			return true;
		}
	};
}

export function textOf(node) {
	if (node === null || node === undefined)
		return '';
	if (typeof(node) === 'string')
		return node;
	if (Array.isArray(node))
		return node.map(textOf).join('');
	if (node.nodeType === TEXT_NODE)
		return node.textContent;
	if (node.nodeType === ELEMENT_NODE)
		return node.childNodes.map(textOf).join('');
	return '';
}

export function walkElements(node, callback) {
	if (node === null || node === undefined)
		return;
	if (Array.isArray(node)) {
		node.forEach(function(item) { walkElements(item, callback); });
		return;
	}
	if (node.nodeType !== ELEMENT_NODE)
		return;
	callback(node);
	node.childNodes.forEach(function(child) { walkElements(child, callback); });
}

export function makeEvent(node, type, props) {
	const event = Object.assign({
		type: type,
		target: node,
		currentTarget: node,
		defaultPrevented: false,
		preventDefault: function() { this.defaultPrevented = true; },
		stopPropagation: function() {}
	}, props || {});
	return event;
}

export function dispatch(node, type, props) {
	const event = makeEvent(node, type, props);
	node.dispatch(type, event);
	return event;
}

export function dispatchDocument(document, type, props) {
	const event = makeEvent(document.activeElement, type, props);
	event.currentTarget = document;
	document.dispatch(type, event);
	return event;
}

export function click(node) {
	return dispatch(node, 'click');
}
