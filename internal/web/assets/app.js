'use strict';
(function(CP) {
	var E = CP.dom.el;
	var dom = CP.dom;
	var runtime = CP.runtime;
	var api = CP.api;

	var routes = [
		{ name: 'overview', title: '概览' },
		{ name: 'devices', title: '设备' },
		{ name: 'upstreams', title: '上游与路由' },
		{ name: 'flows', title: 'Flows' },
		{ name: 'rewrites', title: '请求修改' },
		{ name: 'plugins', title: '插件' },
		{ name: 'diagnose', title: '诊断' },
		{ name: 'settings', title: '设置' }
	];
	var routeMap = {};
	routes.forEach(function(route) {
		routeMap[route.name] = route;
	});

	var appEl = null;
	var viewRoot = null;
	var navLinks = {};
	var navToken = 0;
	var sessionCheckSeq = 0;
	var authenticated = false;
	var currentUser = '';
	var currentView = null;
	CP.auth.loggingOut = false;

	function setSession(username, csrf) {
		CP.session = { authenticated: true, username: username, csrf: csrf };
		authenticated = true;
		currentUser = username;
	}

	function clearSession() {
		CP.session = { authenticated: false, username: '', csrf: '' };
		authenticated = false;
		currentUser = '';
	}

	function routeFromLocation() {
		var hash = String(window.location.hash || '');
		if (hash.indexOf('#/') === 0)
			hash = hash.slice(2);
		else if (hash.charAt(0) === '#')
			hash = hash.slice(1);
		hash = hash.split('?')[0].replace(/\/+$/, '');
		return Object.prototype.hasOwnProperty.call(routeMap, hash) ? hash : '';
	}

	function resolveRouteName() {
		var name = routeFromLocation();
		if (name)
			return name;
		if (window.history && typeof(window.history.replaceState) === 'function')
			window.history.replaceState(null, '', '#/overview');
		return 'overview';
	}

	function setActiveNav(name) {
		routes.forEach(function(route) {
			var link = navLinks[route.name];
			if (!link)
				return;
			if (route.name === name)
				link.setAttribute('aria-current', 'page');
			else
				link.removeAttribute('aria-current');
		});
	}

	function bootView(page) {
		return E('div', { 'class': page ? 'cp-boot cp-boot-page' : 'cp-boot', role: 'status' }, [
			E('span', { 'class': 'cp-spinner', 'aria-hidden': 'true' }),
			E('p', {}, '正在加载控制台…')
		]);
	}

	function renderBootError(message) {
		dom.content(appEl, [
			E('section', { 'class': 'cp-center-wrap' }, [
				E('div', { 'class': 'cp-message-card' }, [
					E('span', { 'class': 'cp-brand-mark', 'aria-hidden': 'true' }, 'CP'),
					E('h1', {}, '无法打开控制台'),
					E('p', { 'class': 'cp-warn' }, message),
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-action',
						'click': function() { checkSession(); }
					}, '重试')
				])
			])
		]);
		document.title = '无法打开控制台 · 抓包代理';
	}

	function loginErrorMessage(err) {
		if (err && err.code === 'login_rate_limited') {
			var wait = err.retryAfter ? '，请 ' + err.retryAfter + ' 秒后重试' : '，请稍后再试';
			return '登录失败次数过多' + wait;
		}
		if (err && err.code === 'invalid_credentials')
			return '用户名或密码错误';
		if (err && err.message)
			return err.message;
		return '登录失败';
	}

	function renderLogin(message) {
		var errorNode = E('p', { 'class': 'cp-form-error', role: 'alert' }, message || '');
		var usernameInput = E('input', {
			'id': 'cp-login-username',
			'name': 'username',
			'type': 'text',
			'autocomplete': 'username',
			'autocapitalize': 'none',
			'spellcheck': 'false',
			'required': 'required'
		});
		var passwordInput = E('input', {
			'id': 'cp-login-password',
			'name': 'password',
			'type': 'password',
			'autocomplete': 'current-password',
			'required': 'required'
		});
		var submitButton = E('button', {
			'type': 'submit',
			'class': 'cbi-button cbi-button-action cp-button-block'
		}, '登录');
		var form = E('form', { 'class': 'cp-login-form', 'novalidate': true }, [
			E('div', { 'class': 'cp-field' }, [
				E('label', { 'for': 'cp-login-username' }, '用户名'),
				usernameInput
			]),
			E('div', { 'class': 'cp-field' }, [
				E('label', { 'for': 'cp-login-password' }, '密码'),
				passwordInput
			]),
			errorNode,
			submitButton,
			E('p', { 'class': 'cp-login-note' }, '忘记密码？请在路由器 LuCI 的“服务 → 抓包代理”页面中重置 Web 管理员密码。'),
			E('p', { 'class': 'cp-login-warning' }, '控制台使用 HTTP 明文传输，请仅在可信网络中管理。')
		]);
		var page = E('div', { 'class': 'cp-login-page' }, [
			E('div', { 'class': 'cp-login-card' }, [
				E('div', { 'class': 'cp-login-brand' }, [
					E('span', { 'class': 'cp-brand-mark', 'aria-hidden': 'true' }, 'CP'),
					E('div', {}, [
						E('h1', {}, '抓包代理控制台'),
						E('p', { 'class': 'cp-muted' }, '登录后管理设备、上游路由、Flows 与诊断。')
					])
				]),
				form
			])
		]);
		dom.content(appEl, [ page ]);
		document.title = '登录 · 抓包代理';
		usernameInput.focus();

		var busy = false;
		form.addEventListener('submit', function(ev) {
			ev.preventDefault();
			if (busy)
				return;
			var username = usernameInput.value.trim();
			var password = passwordInput.value;
			if (!username) {
				errorNode.textContent = '请输入用户名';
				usernameInput.focus();
				return;
			}
			if (!password) {
				errorNode.textContent = '请输入密码';
				passwordInput.focus();
				return;
			}
			busy = true;
			submitButton.disabled = true;
			submitButton.textContent = '正在登录…';
			errorNode.textContent = '';
			api.fetch('/api/login', {
				method: 'POST',
				body: { username: username, password: password },
				skipUnauthorized: true
			}).then(function(result) {
				passwordInput.value = '';
				if (!result || typeof(result.username) !== 'string' || !result.csrf_token) {
					busy = false;
					submitButton.disabled = false;
					submitButton.textContent = '登录';
					errorNode.textContent = '登录响应格式异常，请重试';
					passwordInput.focus();
					return;
				}
				startAuthenticatedSession(result.username, result.csrf_token);
			}, function(err) {
				busy = false;
				submitButton.disabled = false;
				submitButton.textContent = '登录';
				passwordInput.value = '';
				errorNode.textContent = loginErrorMessage(err);
				passwordInput.focus();
			});
		});
	}

	function renderShell() {
		navLinks = {};
		var nav = E('nav', { 'class': 'cp-nav', 'aria-label': '控制台导航' });
		routes.forEach(function(route) {
			var link = E('a', {
				'class': 'cp-nav-link',
				'href': '#/' + route.name,
				'data-route': route.name
			}, route.title);
			navLinks[route.name] = link;
			nav.appendChild(link);
		});

		var logoutButton = E('button', {
			'type': 'button',
			'class': 'cp-logout',
			'aria-label': '退出登录'
		}, '退出');
		logoutButton.addEventListener('click', handleLogout);

		viewRoot = E('div', {
			'id': 'cp-view',
			'class': 'cp-view',
			'tabindex': '-1'
		});
		var header = E('header', { 'class': 'cp-header' }, [
			E('div', { 'class': 'cp-header-inner' }, [
				E('a', {
					'class': 'cp-brand',
					'href': '#/overview',
					'aria-label': '抓包代理控制台首页'
				}, [
					E('span', { 'class': 'cp-brand-mark', 'aria-hidden': 'true' }, 'CP'),
					E('span', {}, '抓包代理')
				]),
				nav,
				E('div', { 'class': 'cp-user' }, [
					E('span', {
						'class': 'cp-user-name',
						'aria-label': '当前用户：' + currentUser
					}, currentUser),
					logoutButton
				])
			])
		]);
		var shell = E('div', { 'class': 'cp-shell' }, [
			header,
			E('div', { 'class': 'cp-content' }, [ viewRoot ])
		]);
		dom.content(appEl, [ shell ]);
	}

	function startAuthenticatedSession(username, csrf) {
		setSession(username, csrf);
		if (!window.location.hash || !routeFromLocation())
			resolveRouteName();
		renderShell();
		loadCurrentRoute();
	}

	function reportUnexpectedError(err) {
		if (CP.common && typeof(CP.common.notifyError) === 'function')
			CP.common.notifyError(err);
		else if (!err || !err.reported)
			runtime.notify('error', (err && err.message) || '页面加载失败');
	}

	function discardCurrentView() {
		if (currentView && typeof(currentView.destroy) === 'function')
			currentView.destroy();
		currentView = null;
	}

	function canLeaveCurrentView() {
		if (!currentView || typeof(currentView.hasUnsavedChanges) !== 'function' || !currentView.hasUnsavedChanges())
			return true;
		return window.confirm('当前页面有未保存的修改，确定离开吗？');
	}

	function showViewError(name, err) {
		var meta = routeMap[name] || { title: '页面' };
		var message = (err && err.message) || '未知错误';
		dom.content(viewRoot, [
			E('div', { 'class': 'capture-proxy-page' }, [
				E('h2', {}, meta.title),
				E('p', { 'class': 'cp-warn' }, '页面加载失败：' + message),
				E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function() { window.location.reload(); }
				}, '重新加载')
			])
		]);
	}

	function loadCurrentRoute() {
		if (!authenticated || !viewRoot)
			return;
		var name = resolveRouteName();
		if (currentView && currentView.route !== name) {
			if (!canLeaveCurrentView()) {
				var previousHash = '#/' + currentView.route;
				if (window.history && typeof(window.history.replaceState) === 'function')
					window.history.replaceState(null, '', previousHash);
				else
					window.location.hash = previousHash;
				return;
			}
			discardCurrentView();
		} else if (currentView) {
			discardCurrentView();
		}
		var definition = CP.views.get(name);
		var token = navToken = runtime.resetView();
		document.body.setAttribute('data-route', name);
		setActiveNav(name);
		document.title = routeMap[name].title + ' · 抓包代理';
		window.scrollTo(0, 0);
		viewRoot.setAttribute('aria-busy', 'true');
		dom.content(viewRoot, [ bootView(false) ]);

		if (!definition) {
			viewRoot.removeAttribute('aria-busy');
			showViewError(name, new Error('页面脚本未加载'));
			return;
		}
		var instance = Object.create(definition);
		instance.route = name;
		currentView = instance;
		Promise.resolve().then(function() {
			return instance.load();
		}).then(function(data) {
			if (token !== navToken || !authenticated)
				return;
			var node = instance.render(data);
			if (token !== navToken || !authenticated)
				return;
			dom.content(viewRoot, node);
			viewRoot.removeAttribute('aria-busy');
			viewRoot.focus({ preventScroll: true });
			window.scrollTo(0, 0);
		}).catch(function(err) {
			if (token !== navToken || !authenticated)
				return;
			discardCurrentView();
			viewRoot.removeAttribute('aria-busy');
			reportUnexpectedError(err);
			showViewError(name, err);
		});
	}

	function handleUnauthorized() {
		if (!authenticated)
			return;
		discardCurrentView();
		clearSession();
		CP.auth.loggingOut = false;
		navToken = runtime.resetView();
		viewRoot = null;
		renderLogin('会话已过期，请重新登录');
	}

	function finishLogout() {
		CP.auth.loggingOut = false;
		discardCurrentView();
		clearSession();
		navToken = runtime.resetView();
		viewRoot = null;
		if (window.history && typeof(window.history.replaceState) === 'function')
			window.history.replaceState(null, '', '#/overview');
		renderLogin('');
	}

	function handleLogout(ev) {
		if (CP.auth.loggingOut)
			return;
		if (!canLeaveCurrentView())
			return;
		CP.auth.loggingOut = true;
		var button = ev.currentTarget;
		button.disabled = true;
		api.fetch('/api/logout', {
			method: 'POST',
			headers: { 'X-CSRF-Token': CP.session.csrf || '' }
		}).then(function() {
			finishLogout();
		}, function(err) {
			if (err && (err.reported || err.cancelled))
				return;
			CP.auth.loggingOut = false;
			button.disabled = false;
			runtime.notify('error', '退出失败：' + ((err && err.message) || '未知错误'));
		});
	}

	function checkSession() {
		var token = ++sessionCheckSeq;
		dom.content(appEl, [ bootView(true) ]);
		api.fetch('/api/session', { method: 'GET', skipUnauthorized: true }).then(function(data) {
			if (token !== sessionCheckSeq)
				return;
			if (data && data.authenticated === true) {
				if (typeof(data.username) !== 'string' || !data.username || !data.csrf_token) {
					clearSession();
					renderLogin('会话信息异常，请重新登录');
					return;
				}
				startAuthenticatedSession(data.username, data.csrf_token);
				return;
			}
			clearSession();
			renderLogin('');
		}, function(err) {
			if (token !== sessionCheckSeq)
				return;
			if (err && err.status === 401) {
				clearSession();
				renderLogin('会话已过期，请重新登录');
				return;
			}
			renderBootError((err && err.message) || '加载会话失败');
		});
	}

	function boot() {
		appEl = document.getElementById('app');
		if (!appEl)
			return;
		CP.auth.handleUnauthorized = handleUnauthorized;
		window.addEventListener('hashchange', function() {
			if (authenticated)
				loadCurrentRoute();
		});
		checkSession();
	}

	if (document.readyState === 'loading')
		document.addEventListener('DOMContentLoaded', boot);
	else
		boot();
})(window.CaptureProxy);
