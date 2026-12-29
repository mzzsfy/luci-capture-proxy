'use strict';
(function(global) {
	var CP = global.CaptureProxy = global.CaptureProxy || {};

	CP.session = CP.session || { authenticated: false, username: '', csrf: '' };
	CP.auth = CP.auth || { handleUnauthorized: function() {} };

	var viewDefinitions = {};
	CP.views = {
		define: function(name, definition) {
			viewDefinitions[name] = definition;
		},
		get: function(name) {
			return Object.prototype.hasOwnProperty.call(viewDefinitions, name) ? viewDefinitions[name] : null;
		}
	};

	function isNode(value) {
		return !!(value && typeof(value) === 'object' && typeof(value.nodeType) === 'number');
	}

	function isPlainObject(value) {
		return !!value && Object.prototype.toString.call(value) === '[object Object]';
	}

	function appendChildren(parent, children) {
		for (var i = 0; i < children.length; i++) {
			var child = children[i];
			if (child === null || child === undefined || child === false || child === true)
				continue;
			if (Array.isArray(child)) {
				appendChildren(parent, child);
				continue;
			}
			if (isNode(child)) {
				parent.appendChild(child);
				continue;
			}
			parent.appendChild(document.createTextNode(String(child)));
		}
	}

	function applyAttribute(node, key, value) {
		if (key === 'type')
			return;
		if (typeof(value) === 'function') {
			node.addEventListener(key.replace(/^on/, ''), value);
			return;
		}
		if (value === null || value === undefined || value === false)
			return;
		if (key === 'class' || key === 'className') {
			node.className = String(value);
			return;
		}
		if (key === 'value') {
			node.value = String(value);
			return;
		}
		if (key === 'checked' || key === 'selected' || key === 'disabled' ||
			key === 'readOnly' || key === 'required' || key === 'multiple' ||
			key === 'autofocus' || key === 'hidden') {
			node[key] = !!value;
			return;
		}
		if (key === 'style' && typeof(value) === 'object') {
			Object.keys(value).forEach(function(name) {
				node.style[name] = value[name];
			});
			return;
		}
		node.setAttribute(key, String(value));
	}

	function el(tag, attrs) {
		var node = document.createElement(tag);
		var childStart = 2;
		if (!isPlainObject(attrs)) {
			attrs = null;
			childStart = 1;
		}
		if (attrs) {
			if (Object.prototype.hasOwnProperty.call(attrs, 'type'))
				node.setAttribute('type', String(attrs.type));
			Object.keys(attrs).forEach(function(key) {
				applyAttribute(node, key, attrs[key]);
			});
		}
		if (arguments.length > childStart)
			appendChildren(node, Array.prototype.slice.call(arguments, childStart));
		return node;
	}

	function content(target, value) {
		if (!target)
			return target;
		while (target.firstChild)
			target.removeChild(target.firstChild);
		appendChildren(target, Array.prototype.slice.call(arguments, 1));
		return target;
	}

	CP.dom = {
		el: el,
		content: content,
		append: function(target, value) {
			appendChildren(target, Array.isArray(value) ? value : [ value ]);
			return target;
		}
	};

	function toastContainer() {
		var node = document.getElementById('cp-toasts');
		if (node)
			return node;
		node = el('div', { id: 'cp-toasts', 'class': 'cp-toasts' });
		document.body.appendChild(node);
		return node;
	}

	function notify(type, message) {
		if (type === 'warn')
			type = 'warning';
		if (type !== 'error' && type !== 'warning' && type !== 'success')
			type = 'info';

		var node = el('div', {
			'class': 'cp-toast cp-toast-' + type,
			'role': type === 'error' || type === 'warning' ? 'alert' : 'status'
		}, [
			el('span', { 'class': 'cp-toast-text' }, message),
			el('button', {
				'type': 'button',
				'class': 'cp-toast-close',
				'aria-label': '关闭提示'
			}, '\u00d7')
		]);
		var close = node.querySelector('.cp-toast-close');
		var timer = null;
		function remove() {
			if (timer) {
				clearTimeout(timer);
				timer = null;
			}
			if (node.parentNode)
				node.parentNode.removeChild(node);
		}
		if (close)
			close.addEventListener('click', remove);
		toastContainer().appendChild(node);
		timer = setTimeout(remove, type === 'error' || type === 'warning' ? 8000 : 4000);
		return node;
	}

	var activeModal = null;
	let viewGeneration = 0;
	const viewCleanup = new Set();

	function resetView() {
		viewGeneration++;
		for (const cleanup of viewCleanup)
			cleanup();
		viewCleanup.clear();
		closeModal(null);
		content(document.getElementById('cp-toasts'), []);
		return viewGeneration;
	}

	function modal(options) {
		options = options || {};
		if (activeModal)
			activeModal.close(null);

		return new Promise(function(resolve) {
			var previousFocus = document.activeElement;
			const generation = viewGeneration;
			var actions = options.actions && options.actions.length
				? options.actions
				: [ { label: '关闭', value: null, className: 'btn' } ];
			var closed = false;
			var titleId = 'cp-modal-title-' + Date.now() + '-' + Math.floor(Math.random() * 1000000);

			var footer = el('div', { 'class': 'cp-modal-actions' });
			var dialog = el('div', {
				'class': 'cp-modal-dialog',
				'role': 'dialog',
				'aria-modal': 'true',
				'aria-labelledby': titleId,
				'tabindex': '-1'
			}, [
				el('h2', { id: titleId, 'class': 'cp-modal-title' }, options.title || ''),
				el('div', { 'class': 'cp-modal-body' }, options.content || []),
				footer
			]);
			var overlay = el('div', { 'class': 'cp-modal-overlay' }, [ dialog ]);

			actions.forEach(function(action) {
				var actionClass = action.className || 'btn';
				var button = el('button', {
					'type': 'button',
					'class': actionClass
				}, action.label || '确定');
				button.addEventListener('click', function() {
					close(action.value === undefined ? null : action.value);
				});
				footer.appendChild(button);
			});

			function focusableElements() {
				return Array.prototype.slice.call(dialog.querySelectorAll(
					'button:not([disabled]), summary, [href], input:not([disabled]), select:not([disabled]), ' +
					'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
				));
			}

			function onKeydown(ev) {
				if (ev.key === 'Escape' || ev.key === 'Esc') {
					ev.preventDefault();
					close(null);
					return;
				}
				if (ev.key !== 'Tab')
					return;
				var items = focusableElements();
				if (!items.length) {
					ev.preventDefault();
					dialog.focus();
					return;
				}
				var first = items[0];
				var last = items[items.length - 1];
				var active = document.activeElement;
				if (ev.shiftKey) {
					if (active === first || !dialog.contains(active)) {
						ev.preventDefault();
						last.focus();
					}
				} else if (active === last || !dialog.contains(active)) {
					ev.preventDefault();
					first.focus();
				}
			}

			function close(value) {
				if (closed)
					return;
				closed = true;
				document.removeEventListener('keydown', onKeydown, true);
				if (overlay.parentNode)
					overlay.parentNode.removeChild(overlay);
				document.body.classList.remove('cp-modal-open');
				var app = document.getElementById('app');
				if (app)
					app.removeAttribute('aria-hidden');
				if (activeModal && activeModal.overlay === overlay)
					activeModal = null;
				if (options.returnFocus || previousFocus) {
					setTimeout(function() {
						if (activeModal || generation !== viewGeneration)
							return;
						const target = options.returnFocus ? options.returnFocus() : previousFocus;
						if (target && document.contains(target) && !target.disabled)
							target.focus();
					}, 0);
				}
				resolve(value);
			}

			overlay.addEventListener('click', function(ev) {
				if (ev.target === overlay)
					close(null);
			});
			document.addEventListener('keydown', onKeydown, true);
			document.body.appendChild(overlay);
			document.body.classList.add('cp-modal-open');
			var app = document.getElementById('app');
			if (app)
				app.setAttribute('aria-hidden', 'true');
			activeModal = { close: close, overlay: overlay };

			const body = dialog.querySelector('.cp-modal-body');
			if (body.scrollHeight > body.clientHeight) {
				body.setAttribute('role', 'region');
				body.setAttribute('aria-labelledby', titleId);
				body.setAttribute('tabindex', '0');
			}
			var focusTarget = focusableElements()[0] || dialog;
			focusTarget.focus();
		});
	}

	function closeModal(value) {
		if (activeModal)
			activeModal.close(value);
	}

	function apiError(code, message, status) {
		var err = new Error(message);
		err.code = code;
		if (status)
			err.status = status;
		return err;
	}

	function networkError(cause) {
		var err = apiError('network_error', '无法连接管理服务，请确认服务正在运行。');
		if (cause)
			err.cause = cause;
		return err;
	}

	function responseError(response, payload) {
		var source = payload && typeof(payload) === 'object' && payload.error && typeof(payload.error) === 'object'
			? payload.error
			: null;
		var message = source && source.message
			? String(source.message)
			: '请求失败（HTTP ' + response.status + '）';
		var err = apiError(source && source.code ? String(source.code) : 'http_error', message, response.status);
		if (source && source.details !== undefined)
			err.details = source.details;
		if (response.status === 429 && response.headers && typeof(response.headers.get) === 'function') {
			var retryAfter = parseInt(response.headers.get('Retry-After'), 10);
			if (isFinite(retryAfter) && retryAfter > 0)
				err.retryAfter = retryAfter;
		}
		return err;
	}

	function hasHeader(headers, name) {
		return Object.keys(headers).some(function(key) {
			return key.toLowerCase() === name.toLowerCase();
		});
	}

	function apiFetch(path, options) {
		options = options || {};
		const generation = viewGeneration;
		const session = CP.session;
		function checkCurrent() {
			if (session !== CP.session || ((path === '/api/rpc' || options.viewScoped) && generation !== viewGeneration)) {
				const error = apiError('cancelled', '页面或会话已变更');
				error.cancelled = true;
				throw error;
			}
		}
		var headers = {};
		if (options.headers) {
			Object.keys(options.headers).forEach(function(key) {
				headers[key] = options.headers[key];
			});
		}
		if (!hasHeader(headers, 'Accept'))
			headers.Accept = 'application/json';
		var init = {
			method: options.method || 'GET',
			headers: headers,
			credentials: 'same-origin',
			cache: 'no-store'
		};
		if (options.signal)
			init.signal = options.signal;
		if (options.body !== undefined) {
			init.body = JSON.stringify(options.body);
			if (!hasHeader(headers, 'Content-Type'))
				headers['Content-Type'] = 'application/json';
		}

		var responsePromise;
		try {
			responsePromise = fetch(path, init);
		} catch (err) {
			return Promise.reject(networkError(err));
		}
		return Promise.resolve(responsePromise).then(function(response) {
			return response.text().then(function(text) {
				checkCurrent();
				var payload = null;
				var parsed = true;
				if (text) {
					try {
						payload = JSON.parse(text);
					} catch (err) {
						parsed = false;
					}
				}
				if (response.ok) {
					if (!parsed)
						throw apiError('invalid_response', '管理接口返回了无法解析的响应', response.status);
					return payload;
				}
				var error = responseError(response, payload);
				if ((response.status === 401 || (response.status === 403 && error.code === 'csrf_failed')) && !options.skipUnauthorized) {
					error.reported = true;
					if (CP.auth && typeof(CP.auth.handleUnauthorized) === 'function')
						CP.auth.handleUnauthorized(error);
				}
				throw error;
			});
		}).catch(function(err) {
			if (err.reported || err.cancelled)
				throw err;
			checkCurrent();
			throw err.status ? err : networkError(err);
		});
	}

	CP.api = { fetch: apiFetch };
	CP.runtime = {
		resetView: resetView,
		onViewReset: cleanup => viewCleanup.add(cleanup),
		notify: notify,
		modal: modal,
		closeModal: closeModal
	};
})(window);
