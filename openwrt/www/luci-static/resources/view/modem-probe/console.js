'use strict';
'require view';
'require dom';
'require fs';
'require ui';
'require poll';

function callApi(action, arg) {
	var args = ['api', action];
	if (arg !== undefined && arg !== null && arg !== '') {
		args.push(typeof arg === 'string' ? arg : JSON.stringify(arg));
	}
	return fs.exec('/usr/bin/modem-probe', args).then(function (res) {
		if (!res || !res.stdout) {
			return { error: (res && res.stderr) ? res.stderr : '无返回内容' };
		}
		try {
			return JSON.parse(res.stdout);
		} catch (e) {
			return { error: 'JSON解析失败: ' + res.stdout.slice(0, 200) };
		}
	}).catch(function (err) {
		return { error: String(err) };
	});
}

function fmtTime(ts) {
	if (!ts) return '-';
	var d = new Date(ts * 1000);
	var p = function (n) { return (n < 10 ? '0' : '') + n; };
	return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function fmtDateTime(ts) {
	if (!ts) return '-';
	var d = new Date(ts * 1000);
	var p = function (n) { return (n < 10 ? '0' : '') + n; };
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
		p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function fmtMethod(m) {
	var map = { 1: 'GET', 2: 'POST', 3: 'HEAD', 4: 'PUT', 5: 'DELETE', 6: 'OPTIONS', 7: 'TRACE', 8: 'CONNECT' };
	return map[m] || (m ? String(m) : 'HTTP');
}

function fmtBytes(b) {
	if (!b) return '0 B';
	if (b < 1024) return b + ' B';
	if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
	return (b / 1048576).toFixed(2) + ' MB';
}

function fmtDur(sec) {
	sec = parseInt(sec, 10) || 0;
	if (sec < 60) return sec + '秒';
	var m = Math.floor(sec / 60);
	var s = sec % 60;
	return s ? (m + '分' + s + '秒') : (m + '分钟');
}

function badge(text, tone) {
	var colors = {
		ok: 'background:#16a34a;color:#fff;',
		warn: 'background:#d97706;color:#fff;',
		bad: 'background:#dc2626;color:#fff;',
		info: 'background:#2563eb;color:#fff;',
		mute: 'background:#64748b;color:#fff;'
	};
	return E('span', {
		style: 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:11.5px;font-weight:600;margin-right:6px;' + (colors[tone] || colors.mute)
	}, text);
}

function downloadText(filename, text) {
	var blob = new Blob([text], { type: 'application/json;charset=utf-8' });
	var url = URL.createObjectURL(blob);
	var a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	setTimeout(function () {
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	}, 200);
}

function maskSecret(v) {
	if (!v) return '-';
	if (v.length <= 4) return '****';
	return v.slice(0, 2) + '****' + v.slice(-2);
}

return view.extend({
	activeTab: 'overview',
	trafficSub: 'http',
	paused: false,
	probeBusy: false,
	sbBusy: false,
	hrBusy: false,
	polBusy: false,
	ufBusy: false,
	scBusy: false,
	auditBusy: false,
	isoBusy: false,
	expBusy: false,
	cfgBusy: false,
	searchQuery: '',
	onlyRisk: false,
	showLoidPlain: false,

	lastStatus: null,
	lastAdmin: null,
	lastConfig: null,
	lastCaps: null,
	lastAudit: null,
	lastHwProfile: null,
	lastExport: null,
	lastEvents: [],
	lastDnsCheck: null,
	lastEbtVerify: null,
	lastDnsCheatVerify: null,
	lastUrlFilter: null,
	lastDiag: '',
	lanDevices: [],
	fullAppCatalog: null,
	appPickerBusy: false,
	termWS: null,
	termConnected: false,
	termBuffer: '',
	termOutEl: null,
	cfgForm: {
		id: '',
		name: '',
		modem_host: '192.168.1.1',
		modem_port: '23',
		modem_user: 'root',
		modem_pass: '',
		bind_iface: '',
		ingest_addr: '',
		has_password: false,
		is_new: false
	},
	fleetBusy: false,
	switchBusy: false,
	labCfg: {
		hr_host: 'neverssl.com',
		hr_uri: '/',
		hr_location: '',
		hr_dur: 180,
		pol_action: 'drop',
		pol_app_ids: [40931],
		pol_custom_apps: '',
		pol_ports: '',
		pol_ip_ports: '',
		pol_mac: '',
		pol_direct: '',
		pol_dur: 180,
		uf_url: '',
		uf_dur: 180,
		sc_ips: '1.1.1.1',
		sc_dur: 180
	},
	expCfg: {
		format: 'opengfw',
		opengfw_action: 'allow',
		start_id: 9001,
		include_probe_block: true,
		categories: {}
	},
	sbCfg: {
		target_ip: '',
		custom_ip: '',
		duration_sec: 180,
		mode: 'all',
		upstream_dns: '223.5.5.5',
		custom_up: '',
		test_domain: 'neverssl.com',
		enable_dnscheat: true,
		rewrite_ttl_5s: true,
		block_dot_853: true,
		custom_landing: true,
		bypass_captive_probe: false,
		rand_host: 'test-' + Math.floor(1000 + Math.random() * 9000) + '.neverssl.com'
	},
	mxCfg: {
		domain: 'example.com',
		plains: ['isp', '223.5.5.5', '223.6.6.6', '119.29.29.29', '114.114.114.114', '180.76.76.76', '8.8.8.8', '1.1.1.1'],
		custom_dns: '',
		encs: ['alidns_doh', 'dnspod_doh', 'cf_doh', 'ali_dot', 'dnspod_dot']
	},

	// Editing state for WAN form
	wanForm: null,

	load: function () {
		return Promise.all([
			callApi('status', 'refresh'),
			callApi('admin_overview'),
			callApi('events', 'kind=all&limit=200'),
			callApi('sandbox_devices'),
			callApi('cfg_get')
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	injectStyles: function () {
		if (document.getElementById('mp-styles')) return;
		var css = [
			'.mp-wrap { font-size:13px; max-width:100%; overflow-x:hidden; box-sizing:border-box; }',
			'.mp-wrap *, .mp-wrap *::before, .mp-wrap *::after { box-sizing:border-box; }',
			'.mp-bar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:11px 14px; border:1px solid rgba(100,116,139,.3); border-radius:8px; margin-bottom:12px; background:rgba(148,163,184,.06); max-width:100%; }',
			'.mp-kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; margin-bottom:12px; max-width:100%; }',
			'.mp-kpi { padding:10px 12px; border:1px solid rgba(100,116,139,.25); border-radius:8px; background:rgba(148,163,184,.04); min-width:0; }',
			'.mp-kpi-label { font-size:11.5px; opacity:.72; margin-bottom:4px; }',
			'.mp-kpi-val { font-size:15px; font-weight:700; word-break:break-word; }',
			'.mp-kpi-sub { font-size:11.5px; opacity:.72; margin-top:3px; word-break:break-word; }',
			'.mp-tabs { display:flex; flex-wrap:wrap; gap:6px; border-bottom:1px solid rgba(100,116,139,.3); margin-bottom:12px; padding-bottom:8px; max-width:100%; }',
			'.mp-tab { padding:6px 14px; border-radius:6px; border:1px solid rgba(100,116,139,.45); background:rgba(148,163,184,.12); color:inherit; cursor:pointer; font-weight:600; font-size:13px; }',
			'.mp-tab.active { background:#2563eb; color:#fff; border-color:#2563eb; }',
			'.mp-subtabs { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }',
			'.mp-subtab { padding:4px 10px; border-radius:5px; border:1px solid rgba(100,116,139,.4); background:rgba(148,163,184,.08); color:inherit; cursor:pointer; font-size:12px; font-weight:600; }',
			'.mp-subtab.active { background:#0f172a; color:#fff; border-color:#0f172a; }',
			'.mp-card { padding:12px 14px; border:1px solid rgba(100,116,139,.26); border-radius:8px; margin-bottom:12px; min-width:0; max-width:100%; overflow-x:auto; }',
			'.mp-card h4 { margin:0 0 10px 0; font-size:14px; font-weight:700; }',
			'.mp-grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:12px; max-width:100%; }',
			'.mp-form-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; margin-bottom:10px; max-width:100%; }',
			'.mp-field { display:flex; flex-direction:column; gap:5px; min-width:0; max-width:100%; }',
			'.mp-field label { font-size:12px; font-weight:600; opacity:.85; }',
			'.mp-field select, .mp-field input[type="text"], .mp-field input[type="password"], .mp-field input[type="number"] { width:100%; max-width:100%; min-width:0; }',
			'.mp-wrap input[type="text"], .mp-wrap input[type="password"], .mp-wrap input[type="number"], .mp-wrap select { border:1px solid rgba(100,116,139,.55) !important; border-radius:5px; padding:5px 8px; color:inherit !important; background:rgba(148,163,184,.08) !important; min-height:32px; max-width:100%; box-sizing:border-box; }',
			'.mp-wrap .cbi-button { white-space:nowrap; flex-shrink:0; }',
			'.mp-table { width:100%; border-collapse:collapse; font-size:12px; }',
			'.mp-table th, .mp-table td { padding:6px 8px; border-bottom:1px solid rgba(100,116,139,.2); text-align:left; vertical-align:middle; word-break:break-word; }',
			'.mp-table th { font-weight:700; background:rgba(148,163,184,.09); white-space:nowrap; }',
			'.mp-mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; }',
			'.mp-pre { max-height:260px; overflow:auto; padding:10px; border-radius:6px; background:rgba(0,0,0,.06); font-family:ui-monospace,Consolas,monospace; font-size:11.5px; white-space:pre-wrap; word-break:break-all; }',
			'.mp-row { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:8px; max-width:100%; }',
			'.mp-toggles { display:flex; flex-wrap:wrap; align-items:center; gap:10px 14px; padding:8px 12px; border:1px dashed rgba(100,116,139,.35); border-radius:8px; margin-bottom:10px; max-width:100%; }',
			'.mp-risk-row { background:rgba(220,38,38,.08); }',
			'.mp-note { font-size:12px; opacity:.8; margin-bottom:10px; line-height:1.55; word-break:break-word; }',
			'.mp-term-box { height:400px; overflow:auto; padding:12px 14px; border-radius:6px; background:#0b1220; color:#e2e8f0; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; line-height:1.5; white-space:pre-wrap; word-break:break-all; border:1px solid #334155; }',
			'.mp-modal-mask { position:fixed; inset:0; z-index:9999; background:rgba(15,23,42,.62); display:flex; align-items:center; justify-content:center; padding:16px; backdrop-filter:blur(2px); }',
			'.mp-modal { width:min(920px,96vw); max-height:88vh; display:flex; flex-direction:column; border-radius:12px; background:var(--background-color-high,#fff); color:var(--text-color-highest,#0f172a); border:1px solid rgba(100,116,139,.35); box-shadow:0 20px 60px rgba(0,0,0,.35); overflow:hidden; font-size:13px; }',
			'.mp-modal-hdr { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:12px 16px; border-bottom:1px solid rgba(100,116,139,.25); background:rgba(148,163,184,.08); }',
			'.mp-modal-bar { padding:10px 16px; border-bottom:1px solid rgba(100,116,139,.2); display:flex; flex-direction:column; gap:8px; }',
			'.mp-modal-cats { display:flex; flex-wrap:wrap; gap:6px; }',
			'.mp-cat-pill { padding:3px 10px; border-radius:14px; border:1px solid rgba(100,116,139,.4); background:rgba(148,163,184,.08); color:inherit; cursor:pointer; font-size:11.5px; font-weight:600; }',
			'.mp-cat-pill.active { background:#2563eb; color:#fff; border-color:#2563eb; }',
			'.mp-modal-body { flex:1 1 auto; overflow-y:auto; -webkit-overflow-scrolling:touch; padding:12px 16px; }',
			'.mp-app-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(185px,1fr)); gap:8px; }',
			'.mp-app-item { display:flex; align-items:flex-start; gap:7px; padding:8px 10px; border-radius:8px; border:1px solid rgba(100,116,139,.28); background:rgba(148,163,184,.04); cursor:pointer; transition:border-color .12s, background .12s; user-select:none; }',
			'.mp-app-item:hover { border-color:rgba(37,99,235,.55); background:rgba(37,99,235,.06); }',
			'.mp-app-item.selected { border-color:#2563eb; background:rgba(37,99,235,.13); box-shadow:inset 0 0 0 1px rgba(37,99,235,.35); }',
			'.mp-app-meta { min-width:0; flex:1; }',
			'.mp-app-name { font-weight:700; font-size:12.5px; line-height:1.3; word-break:break-word; }',
			'.mp-app-sub { font-size:11px; opacity:.72; margin-top:2px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }',
			'.mp-modal-ftr { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:11px 16px; border-top:1px solid rgba(100,116,139,.25); background:rgba(148,163,184,.06); }',
			'.mp-chip { display:inline-flex; align-items:center; gap:5px; padding:2px 8px; border-radius:12px; font-size:11.5px; font-weight:600; background:rgba(37,99,235,.14); border:1px solid rgba(37,99,235,.35); color:inherit; }',
			'.mp-chip-x { cursor:pointer; opacity:.75; font-weight:700; padding:0 2px; }',
			'.mp-chip-x:hover { opacity:1; color:#dc2626; }'
		].join('\n');
		var st = document.createElement('style');
		st.id = 'mp-styles';
		st.textContent = css;
		document.head.appendChild(st);
	},

	isFormTab: function () {
		return this.activeTab === 'wan' || this.activeTab === 'reg' || this.activeTab === 'lansec' || this.activeTab === 'audit' || this.activeTab === 'term' || this.activeTab === 'settings';
	},

	refreshStatusOnly: function (forceRefresh) {
		var self = this;
		var jobs = [callApi('status', forceRefresh ? 'refresh' : '')];
		if (self.activeTab === 'traffic' || self.activeTab === 'dns') {
			jobs.push(callApi('events', 'kind=all&limit=250'));
		}
		return Promise.all(jobs).then(function (res) {
			if (res[0] && !res[0].error) self.lastStatus = res[0];
			if (res[1] && Array.isArray(res[1].events)) self.lastEvents = res[1].events;
			self.rerenderTopBar();
			if (!self.isFormTab()) {
				self.rerenderTabBody();
			}
		});
	},

	refreshAdmin: function () {
		var self = this;
		return Promise.all([
			callApi('status', 'refresh'),
			callApi('admin_overview')
		]).then(function (res) {
			if (res[0] && !res[0].error) self.lastStatus = res[0];
			if (res[1] && res[1].ok) self.lastAdmin = res[1];
			self.rerenderTopBar();
			self.rerenderTabBody();
		});
	},

	switchModemProfile: function (profileId) {
		var self = this;
		if (!profileId || self.switchBusy) return Promise.resolve();
		self.switchBusy = true;
		if (self.termWS) {
			try { self.termWS.close(); } catch (e) {}
			self.termWS = null;
			self.termConnected = false;
		}
		self.rerenderTopBar();
		self.rerenderTabBody();
		return callApi('profile_select', { id: profileId }).then(function (r) {
			self.switchBusy = false;
			if (r && r.ok) {
				if (r.config) {
					self.lastConfig = r.config;
					self.syncCfgFormFromServer(r.config);
				}
				if (r.caps) self.lastCaps = r.caps;
				self.lastAdmin = null;
				self.lastAudit = null;
				self.lastHwProfile = null;
				self.lastDiag = '';
				ui.addNotification(null, E('p', '已切换当前光猫：' + ((r.config && r.config.active_profile_name) || profileId) + ' (' + ((r.config && r.config.modem_host) || '') + ')'), 'info');
				return self.refreshAdmin();
			} else {
				ui.addNotification(null, E('p', '切换光猫失败：' + ((r && r.error) || '未知错误')), 'danger');
				self.rerenderTopBar();
				self.rerenderTabBody();
			}
		}).catch(function (e) {
			self.switchBusy = false;
			ui.addNotification(null, E('p', '切换异常：' + e.message), 'danger');
			self.rerenderTopBar();
			self.rerenderTabBody();
		});
	},

	// ======================== TOP STATUS BAR ========================
	explainOfflineError: function (rawErr) {
		var s = String(rawErr || '').trim();
		var lo = s.toLowerCase();
		if (!s) return '尚未连通光猫 Telnet，请检查光猫 IP、Telnet 开关及账号密码。';
		if (lo.indexOf('connection refused') >= 0) {
			return '连接被拒绝（connection refused）：光猫尚未开启 Telnet（23 端口），或端口号不对。';
		}
		if (lo.indexOf('timeout') >= 0 || lo.indexOf('i/o timeout') >= 0 || lo.indexOf('no route') >= 0 || lo.indexOf('unreachable') >= 0) {
			return '连接超时 / 网络不可达：软路由可能还没配通光猫同网段管理口（如 192.168.1.254），或光猫 IP 不正确。';
		}
		if (lo.indexOf('login') >= 0 || lo.indexOf('password') >= 0 || lo.indexOf('incorrect') >= 0 || lo.indexOf('auth') >= 0 || lo.indexOf('eof') >= 0) {
			return 'Telnet 登录认证失败：账号或密码不对（默认尝试的是 root / Zte521，请改为你光猫实际的 Telnet 密码）。';
		}
		return '连接错误：' + s;
	},

	renderTopBar: function () {
		var self = this;
		var st = this.lastStatus || {};
		var m = st.metrics || {};
		var adm = this.lastAdmin || {};
		var dev = adm.dev_info || {};
		var cfg = this.lastConfig || {};
		var rogues = m.rogue_plugins || [];

		var connBadge = m.online ? badge('光猫在线', 'ok') : badge('光猫离线', 'bad');
		var ponBadge = (m.pon_status && m.pon_status.indexOf('Registered') >= 0) ? badge('PON 已注册', 'ok') : badge(m.pon_status || 'PON 未知', 'warn');
		var probeBadge = m.probe_running ? badge('监测运行中', 'info') : badge('监测已停', 'mute');
		var rogueBadge = rogues.length > 0 ? badge('发现原版插件: ' + rogues.join(','), 'bad') : badge('无异常插件', 'ok');
		var cheatBadge = m.dnscheat_enable === 1
			? badge('dnscheat 劫持激活' + (m.dnscheat_expires_in_sec > 0 ? (' (' + fmtDur(m.dnscheat_expires_in_sec) + ')') : ''), 'bad')
			: badge('dnscheat 关闭', 'ok');
		var sb = st.sandbox || {};
		var sbBadge = sb.active
			? badge('单机劫持中: ' + (sb.target_name || sb.target_ip) + ' (' + fmtDur(sb.expires_in_sec || 0) + ')', 'bad')
			: '';
		var lab = st.lab || {};
		var hrBadge = (lab.hredirect && lab.hredirect.active)
			? badge('302强跳: ' + lab.hredirect.host + ' (' + fmtDur(lab.hredirect.expires_in_sec || 0) + ')', 'bad')
			: '';
		var polBadge = (lab.pktpolicy && lab.pktpolicy.active)
			? badge('内核掐流: ' + (lab.pktpolicy.policy_action || 'drop') + ' (' + fmtDur(lab.pktpolicy.expires_in_sec || 0) + ')', 'bad')
			: '';
		var ufBadge = (lab.urlredir && lab.urlredir.active)
			? badge('urlRedir=1 (' + fmtDur(lab.urlredir.expires_in_sec || 0) + ')', 'bad')
			: '';
		var scBadge = (lab.safecat && lab.safecat.active)
			? badge('安全猫封禁: ' + ((lab.safecat.ips || []).length) + '个IP (' + fmtDur(lab.safecat.expires_in_sec || 0) + ')', 'bad')
			: '';

		var caps = st.caps || this.lastCaps || {};
		var hostDisp = st.modem_host || cfg.modem_host || '192.168.1.1';
		var bindDisp = st.bind_iface || cfg.bind_iface || '';
		var modelDisp = dev.ModelName || caps.model_name || '中兴光猫';
		var profiles = Array.isArray(cfg.profiles) ? cfg.profiles : [];
		var activeProfId = cfg.active_profile_id || st.active_profile_id || '';
		var activeProfName = cfg.active_profile_name || st.active_profile_name || '';

		var profileSwitcher = profiles.length > 1 ? E('select', {
			style: 'min-height:28px;padding:2px 8px;font-size:12px;font-weight:600;',
			disabled: self.switchBusy ? 'disabled' : null,
			'change': function (ev) {
				var targetId = ev.target.value;
				if (targetId && targetId !== activeProfId) {
					self.switchModemProfile(targetId);
				}
			}
		}, profiles.map(function (p) {
			var label = (p.name || p.id) + ' (' + p.modem_host + (p.bind_iface ? (' @ ' + p.bind_iface) : '') + ')';
			return E('option', { value: p.id, selected: p.id === activeProfId ? 'selected' : null }, label);
		})) : '';

		var titleText = (activeProfName && profiles.length > 1 ? (activeProfName + ' · ') : '') +
			modelDisp + ' (' + hostDisp + (bindDisp ? (' @ ' + bindDisp) : '') + ')';

		var topBar = E('div', { 'class': 'mp-bar' }, [
			E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:6px;' }, [
				profileSwitcher,
				E('strong', { style: 'margin-right:4px;' }, titleText),
				connBadge, ponBadge, probeBadge, rogueBadge, cheatBadge, sbBadge, hrBadge, polBadge, ufBadge, scBadge
			]),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;' }, [
				!m.online ? E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function () {
						self.activeTab = 'settings';
						self.rerenderTopBar();
						self.rerenderTabBar();
						self.rerenderTabBody();
					}
				}, '配置光猫连接') : '',
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () { return self.refreshAdmin(); })
				}, '刷新全部'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_save_flash').then(function (r) {
							ui.addNotification(null, E('p', r.ok ? '当前光猫配置已保存至闪存。' : ('保存失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
						});
					})
				}, '保存到闪存'),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': ui.createHandlerFn(this, function () {
						if (!window.confirm('确认保存配置并重启光猫？重启期间宽带会短暂中断约 40-60 秒。')) return;
						return callApi('admin_reboot').then(function (r) {
							ui.addNotification(null, E('p', r.ok ? '已发送重启指令，光猫正在重启。' : ('重启失败: ' + (r.error || ''))), r.ok ? 'warning' : 'danger');
						});
					})
				}, '重启光猫')
			])
		]);

		if (m.online) return topBar;

		var errHint = this.explainOfflineError(m.error || caps.error);
		var isFirstRun = cfg.configured === false;
		var banner = E('div', {
			style: 'padding:11px 14px;border-radius:8px;margin-bottom:12px;border:1px solid rgba(217,119,6,.55);background:rgba(245,158,11,.10);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;'
		}, [
			E('div', { style: 'min-width:220px;flex:1 1 320px;line-height:1.55;' }, [
				E('div', { style: 'font-weight:700;margin-bottom:2px;' },
					isFirstRun
						? '首次使用提示：尚未配置光猫 Telnet 连接'
						: ('当前未连接到光猫（' + hostDisp + ':' + (cfg.modem_port || '23') + '）')
				),
				E('div', { style: 'font-size:12.5px;opacity:.92;' }, errHint),
				E('div', { style: 'font-size:12px;opacity:.8;margin-top:2px;' },
					'需先开启光猫 Telnet（23 端口），并在软路由接光猫的网口配置同网段静态地址（如 192.168.1.254），然后在「连接设置」填入光猫 IP 与 Telnet 账号密码。'
				)
			]),
			this.activeTab !== 'settings' ? E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function () {
					self.activeTab = 'settings';
					self.rerenderTopBar();
					self.rerenderTabBar();
					self.rerenderTabBody();
				}
			}, '前往填写账号密码 →') : ''
		]);

		return E('div', {}, [topBar, banner]);
	},

	// ======================== TAB 1: OVERVIEW ========================
	renderTabOverview: function () {
		var self = this;
		var st = this.lastStatus || {};
		var m = st.metrics || {};
		var adm = this.lastAdmin || {};
		var dev = adm.dev_info || {};
		var wans = adm.wans || [];
		var safs = adm.saf_plugins || [];
		var trend = st.trend || [];
		var telCfg = adm.telnet_cfg || {};
		var telExitSec = parseInt(telCfg.ExitTime || '0', 10) || 0;
		var needPersistTelnetWarn = !!adm.ok && (telCfg.Lan_Enable !== '1' || (telExitSec > 0 && telExitSec < 86400));
		var telnetWarnBanner = needPersistTelnetWarn ? E('div', {
			style: 'padding:10px 14px;border-radius:8px;margin-bottom:12px;border:1px solid rgba(217,119,6,.55);background:rgba(245,158,11,.10);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;'
		}, [
			E('div', { style: 'min-width:220px;flex:1 1 320px;line-height:1.5;font-size:12.5px;' }, [
				E('strong', {}, '检测到当前光猫 Telnet 可能未永久固化'),
				'（Lan_Enable=' + (telCfg.Lan_Enable || '0') + ' · 超时 ' + (telCfg.ExitTime || '-') + 's）。若当前使用工具开启的临时账号密码，光猫重启后会失去连接且临时密码失效。'
			]),
			E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function () {
					self.activeTab = 'lansec';
					self.rerenderTopBar();
					self.rerenderTabBar();
					self.rerenderTabBody();
				}
			}, '前往 LAN 与安全固化永久 Telnet →')
		]) : '';
		var memAvailMB = m.mem_avail_kb ? (m.mem_avail_kb / 1024).toFixed(1) : '-';
		var memTotalMB = m.mem_total_kb ? (m.mem_total_kb / 1024).toFixed(1) : '-';

		var kpis = E('div', { 'class': 'mp-kpis' }, [
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, '设备型号与版本'),
				E('div', { 'class': 'mp-kpi-val' }, dev.ModelName || (st.caps && st.caps.model_name) || '中兴光猫'),
				E('div', { 'class': 'mp-kpi-sub' }, '软件 ' + (dev.SoftwareVer || '-') + ' / 硬件 ' + (dev.HardwareVer || '-'))
			]),
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, '光模块光功率'),
				E('div', { 'class': 'mp-kpi-val' }, (m.opt_rx_dbm || '-') + ' / ' + (m.opt_tx_dbm || '-') + ' dBm'),
				E('div', { 'class': 'mp-kpi-sub' }, '收光 / 发光 · 温度 ' + (m.opt_temp_c || '-') + '°C · 偏置 ' + (m.opt_bias_ma || '-') + 'mA')
			]),
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, 'SoC 温度与电压'),
				E('div', { 'class': 'mp-kpi-val' }, (m.soc_temp_c || '-') + ' °C'),
				E('div', { 'class': 'mp-kpi-sub' }, '核心电压 ' + (m.soc_volt_mv || '-') + ' mV · CPU ' + (m.cpu_mhz || '-') + ' MHz')
			]),
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, '内存与负载'),
				E('div', { 'class': 'mp-kpi-val' }, memAvailMB + ' / ' + memTotalMB + ' MB'),
				E('div', { 'class': 'mp-kpi-sub' }, 'Load: ' + (m.load_avg || '-'))
			]),
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, '当前 WAN 连接'),
				E('div', { 'class': 'mp-kpi-val' }, wans.length + ' 个接口'),
				E('div', { 'class': 'mp-kpi-sub' }, wans.map(function (w) { return w.wanc_name + '(' + w.mode_label + ')'; }).join(', ') || '无')
			]),
			E('div', { 'class': 'mp-kpi' }, [
				E('div', { 'class': 'mp-kpi-label' }, 'PON 与 TR069 状态'),
				E('div', { 'class': 'mp-kpi-val' }, (m.pon_status || '-').replace('PON_STAT=', '')),
				E('div', { 'class': 'mp-kpi-sub' }, 'TR069: ' + ((adm.mgt_server && adm.mgt_server.Tr069Enable === '1') ? '已开启' : '已关闭'))
			])
		]);

		var devCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '基础信息与网口速率'),
			E('table', { 'class': 'mp-table' }, [
				E('tbody', {}, [
					E('tr', {}, [E('th', { style: 'width:160px;' }, '设备厂商 / OUI'), E('td', {}, (dev.ManuFacturer || 'ZTE') + ' / ' + (dev.ManuFacturerOui || '-')), E('th', { style: 'width:160px;' }, '设备序列号 (SN)'), E('td', { 'class': 'mp-mono' }, dev.SerialNumber || '-')]),
					E('tr', {}, [E('th', {}, '固件构建时间'), E('td', { 'class': 'mp-mono' }, dev.VerDate || '-'), E('th', {}, '管理 MAC'), E('td', { 'class': 'mp-mono' }, (adm.land && adm.land.MAC) || '-')]),
					E('tr', {}, [E('th', {}, '规范版本'), E('td', {}, dev.SpecVer || '-'), E('th', {}, '运行时间'), E('td', { 'class': 'mp-mono' }, m.uptime_sec ? (Math.floor(m.uptime_sec / 3600) + ' 小时 ' + Math.floor((m.uptime_sec % 3600) / 60) + ' 分钟') : '-')]),
					E('tr', {}, [E('th', {}, 'LAN 口实时速率'), E('td', { colspan: 3, 'class': 'mp-mono' }, m.lan_speed || '-')])
				])
			])
		]);

		var kengs = adm.kernel_engines || [];

		var anySafRunning = safs.some(function (p) { return !!p.running; }) || (m.rogue_plugins && m.rogue_plugins.length > 0);
		var safAuto = adm.saf_autostart || {};
		var penv = adm.plugin_env || {};
		var canPersistSaf = (penv.can_persist_saf !== undefined) ? !!penv.can_persist_saf : true;
		var safPersistDisabled = canPersistSaf && !!safAuto.persist_disabled;
		var activeSafSvcs = Array.isArray(safAuto.active_services) ? safAuto.active_services : [];
		var dynCount = safs.filter(function (p) { return !!p.dynamic; }).length;
		var safCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('h4', { style: 'margin:0;' }, '运营商监控插件全量盘点 (' + safs.length + ' 项' + (dynCount > 0 ? (' · 含 ' + dynCount + ' 项动态发现') : '') + ')'),
					penv.framework_label ? badge(penv.framework_label, penv.framework === 'osgi_java' ? 'warn' : 'info') : '',
					anySafRunning ? badge('检测到运行中插件', 'bad') : badge('运行进程已全停', 'ok'),
					canPersistSaf
						? (safPersistDisabled ? badge('容器自启已持久禁用 (防 procd/重启复活)', 'ok') : badge('容器自启开启中 (' + (activeSafSvcs.length ? activeSafSvcs.join('/') : 'appmgr/cloudclt/vpnclient') + ')', 'warn'))
						: badge('非电信 SAF 框架 (建议走 TR069 + 桥接断网隔离)', 'warn')
				]),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					anySafRunning ? E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': ui.createHandlerFn(this, function () {
							return callApi('admin_saf_kill').then(function (r) {
								ui.addNotification(null, E('p', r.ok ? '已临时停止运行中的运营商插件进程并注销 procd 实例。' : ('执行失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
								return self.refreshAdmin();
							});
						})
					}, '临时停止运行进程') : '',
					canPersistSaf ? E('button', {
						'class': 'cbi-button ' + (safPersistDisabled ? 'cbi-button-neutral' : 'cbi-button-reset'),
						'click': ui.createHandlerFn(this, function () {
							var nextEnable = safPersistDisabled;
							var msg = nextEnable
								? '确认恢复原厂 SAF 自启（appmgr / cloudclt / dsmonitor / vpnclient 及备份插件脚本）？恢复后光猫将允许运营商插件按原厂策略启动。'
								: '确认持久禁用 SAF 容器内 appmgr / cloudclt / dsmonitor / vpnclient 及插件自启脚本并清理运行进程？原脚本会先备份在 /opt/upt/apps/info/initd_backup，可随时一键恢复。';
							if (!window.confirm(msg)) return;
							return callApi('admin_saf_autostart', { enable: nextEnable }).then(function (r) {
								ui.addNotification(null, E('p', r && r.ok
									? (nextEnable ? '已从备份恢复原厂 SAF 自启服务。' : '已持久禁用 SAF 自启（含 vpnclient 与插件自启脚本）并清理残留进程，重启不复活。')
									: ('操作失败: ' + ((r && r.error) || '未知错误'))), (r && r.ok) ? 'info' : 'danger');
								return self.refreshAdmin();
							});
						})
					}, safPersistDisabled ? '恢复原厂 SAF 自启' : '彻底禁用 SAF 自启 (防复活)') : E('button', {
						'class': 'cbi-button cbi-button-reset',
						'click': function () {
							self.activeTab = 'lansec';
							self.rerenderTabBar();
							self.rerenderTabBody();
						}
					}, '前往【一键封堵 TR069】')
				])
			]),
			E('div', { 'class': 'mp-note' }, penv.advice || '两档管控说明：「临时停止运行进程」当场注销服务实例并结束进程；「彻底禁用 SAF 自启」会备份并置空 SAF 容器内 appmgr / cloudclt / dsmonitor / vpnclient 等插件自启项，防止容器 procd 每 5 秒保活拉起及重启复活，且可随时一键恢复。'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '插件名称'),
					E('th', {}, '版本 / 厂商'),
					E('th', {}, '类别 / 风险'),
					E('th', {}, '实际功能说明'),
					E('th', {}, '安装 / 运行状态'),
					E('th', {}, '操作')
				])),
				E('tbody', {}, safs.length === 0
					? [E('tr', {}, [E('td', { colspan: 6, style: 'text-align:center;opacity:.65;' }, '未检测到运营商插件')])]
					: safs.map(function (p) {
						var riskTone = p.risk === '高危' ? 'bad' : (p.risk === '中危' ? 'warn' : 'mute');
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono', style: 'font-weight:700;white-space:nowrap;' }, [
								p.name,
								p.dynamic ? E('div', { style: 'margin-top:2px;' }, badge('动态发现', 'info')) : ''
							]),
							E('td', { 'class': 'mp-mono', style: 'white-space:nowrap;' }, (p.version || '-') + ' / ' + (p.vendor || '-')),
							E('td', { style: 'white-space:nowrap;' }, [badge(p.risk || '-', riskTone), E('div', { style: 'font-size:11px;opacity:.78;margin-top:2px;' }, p.category || '')]),
							E('td', { style: 'font-size:12px;line-height:1.45;' }, p.function || '-'),
							E('td', { style: 'white-space:nowrap;' }, [
								p.running ? badge('运行中 (PID ' + p.pid + ')', 'bad') : badge('已停止', 'ok'),
								E('div', { style: 'font-size:11px;opacity:.7;margin-top:2px;' }, p.installed || '-')
							]),
							E('td', { style: 'white-space:nowrap;' }, p.running ? E('button', {
								'class': 'cbi-button cbi-button-reset',
								style: 'padding:2px 8px;font-size:12px;',
								'click': ui.createHandlerFn(self, function () {
									return callApi('admin_saf_kill', p.name).then(function (r) {
										ui.addNotification(null, E('p', r.ok ? ('已停止插件 ' + p.name) : ('停止失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
										return self.refreshAdmin();
									});
								})
							}, '停止') : E('span', { style: 'opacity:.5;' }, '-'))
						]);
					}))
			])
		]);

		var kernelCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '光猫内核级拦截与劫持引擎 (' + kengs.length + ' 套)'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '内核引擎'),
					E('th', {}, '挂载点'),
					E('th', {}, '桥接 PPPoE 穿透'),
					E('th', {}, '实时状态'),
					E('th', {}, '作用机制')
				])),
				E('tbody', {}, kengs.map(function (k) {
					return E('tr', {}, [
						E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, k.name),
						E('td', { 'class': 'mp-mono', style: 'font-size:11.5px;' }, k.hook),
						E('td', { style: 'white-space:nowrap;' }, k.pppoe_capable ? badge('支持穿透 0x8864', 'warn') : badge('仅普通 IP 帧', 'mute')),
						E('td', { style: 'white-space:nowrap;' }, badge(k.state, k.active ? (k.name.indexOf('m01') >= 0 ? 'info' : 'bad') : 'ok')),
						E('td', { style: 'font-size:12px;line-height:1.45;' }, k.detail)
					]);
				}))
			])
		]);

		var latestTrend = trend.length ? [trend[trend.length - 1]] : [];
		var trendCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '最新温度与内存采样'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '采样时间'), E('th', {}, 'SoC 温度'), E('th', {}, '可用内存'), E('th', {}, 'CPU 频率'), E('th', {}, '旁路流量监测')])),
				E('tbody', {}, latestTrend.length ? latestTrend.map(function (pt) {
					return E('tr', {}, [
						E('td', { 'class': 'mp-mono' }, fmtTime(pt.ts)),
						E('td', { 'class': 'mp-mono' }, pt.soc_temp_c + ' °C'),
						E('td', { 'class': 'mp-mono' }, pt.mem_free_mb + ' MB'),
						E('td', { 'class': 'mp-mono' }, pt.cpu_mhz + ' MHz'),
						E('td', {}, pt.probe_running ? badge('运行中', 'info') : badge('未运行', 'mute'))
					]);
				}) : [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;' }, '等待采样...')])])
			])
		]);

		var fleet = Array.isArray(st.fleet) ? st.fleet : [];
		var fleetCard = fleet.length > 1 ? E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '多光猫实时状态总览（共 ' + fleet.length + ' 台）'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-action',
						disabled: self.fleetBusy ? 'disabled' : null,
						'click': function () {
							if (self.fleetBusy) return;
							self.fleetBusy = true;
							self.rerenderTabBody();
							callApi('fleet_refresh').then(function (r) {
								self.fleetBusy = false;
								if (r && r.ok && Array.isArray(r.fleet)) {
									if (!self.lastStatus) self.lastStatus = {};
									self.lastStatus.fleet = r.fleet;
								}
								self.rerenderTabBody();
							}).catch(function () {
								self.fleetBusy = false;
								self.rerenderTabBody();
							});
						}
					}, self.fleetBusy ? '刷新中...' : '刷新全部光猫'),
					E('button', {
						'class': 'cbi-button',
						'click': function () {
							self.activeTab = 'settings';
							self.rerenderTabBar();
							self.rerenderTabBody();
						}
					}, '管理光猫列表')
				])
			]),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '名称'),
					E('th', {}, '地址 / 出口网口'),
					E('th', {}, '状态'),
					E('th', {}, '型号'),
					E('th', {}, 'PON'),
					E('th', {}, '收/发光 (dBm)'),
					E('th', {}, '温度'),
					E('th', {}, '运行时长'),
					E('th', {}, '操作')
				])),
				E('tbody', {}, fleet.map(function (it) {
					var stBadge = it.online ? badge('在线', 'ok') : (it.updated_at ? badge('离线', 'bad') : badge('待采样', 'mute'));
					var ponTxt = it.pon_status ? (it.pon_status.indexOf('Registered') >= 0 ? badge('已注册', 'ok') : badge(it.pon_status, 'warn')) : '-';
					var optTxt = it.online ? ((it.opt_rx_dbm || '-') + ' / ' + (it.opt_tx_dbm || '-')) : (it.error ? it.error.slice(0, 48) : '-');
					return E('tr', { style: it.active ? 'background:rgba(37,99,235,.07);' : '' }, [
						E('td', { style: 'font-weight:700;' }, [
							it.name || it.id,
							it.active ? ' ' : '',
							it.active ? badge('当前', 'info') : ''
						]),
						E('td', { 'class': 'mp-mono' }, it.modem_host + ':' + (it.modem_port || '23') + (it.bind_iface ? (' @ ' + it.bind_iface) : '')),
						E('td', {}, stBadge),
						E('td', { 'class': 'mp-mono' }, it.model_name || '-'),
						E('td', {}, ponTxt),
						E('td', { 'class': 'mp-mono' }, optTxt),
						E('td', { 'class': 'mp-mono' }, it.online && it.soc_temp_c ? (it.soc_temp_c + ' °C') : '-'),
						E('td', { 'class': 'mp-mono' }, it.online && it.uptime_sec ? fmtDur(it.uptime_sec) : '-'),
						E('td', {}, it.active
							? badge('正在管理', 'ok')
							: E('button', {
								'class': 'cbi-button cbi-button-apply',
								style: 'padding:2px 8px;font-size:12px;',
								disabled: self.switchBusy ? 'disabled' : null,
								'click': function () { self.switchModemProfile(it.id); }
							}, '切换管理'))
					]);
				}))
			])
		]) : '';

		return E('div', {}, [fleetCard, telnetWarnBanner, kpis, devCard, safCard, kernelCard, trendCard]);
	},

	// ======================== TAB 2: WAN & BRIDGE ========================
	openWanEditor: function (wan) {
		if (!wan) {
			this.wanForm = {
				is_new: true, row_no: -1, wanc_name: '', enable: '1', mode: 'bridge',
				serv_list: 'INTERNET', vlan_id: '41', priority: '0', ip_mode: '3',
				is_nat: '0', igmp_proxy: '1', ppp_user: '', ppp_pass: '', ppp_mtu: '1492',
				ppp_passthrough: '0', bound_ports: ['IGD.LD1.ETH1']
			};
		} else {
			var mode = wan.conn_type === '4' ? 'bridge' : (wan.conn_type === '2' ? 'pppoe' : 'dhcp');
			this.wanForm = {
				is_new: false,
				row_no: wan.row_no,
				wanc_name: wan.wanc_name || '',
				enable: wan.enable || '1',
				mode: mode,
				serv_list: wan.str_serv_list || 'INTERNET',
				vlan_id: wan.vlan_id || '-1',
				priority: wan.priority || '0',
				ip_mode: wan.ip_mode || '3',
				is_nat: wan.is_nat || (mode === 'bridge' ? '0' : '1'),
				igmp_proxy: wan.igmp_proxy || '1',
				ppp_user: (wan.ppp_user && wan.ppp_user !== '******') ? wan.ppp_user : '',
				ppp_pass: '',
				ppp_mtu: wan.ppp_mtu || '1492',
				ppp_passthrough: wan.ppp_passthrough || '0',
				bound_ports: (wan.bound_ports || []).slice()
			};
		}
		this.rerenderTabBody();
	},

	renderTabWan: function () {
		var self = this;
		var adm = this.lastAdmin || {};
		var wans = adm.wans || [];
		var vlans = adm.vlan_binding || [];

		// WAN table
		var wanRows = wans.map(function (w) {
			var isBridge = w.conn_type === '4';
			var portNames = (w.bound_ports || []).map(function (p) { return p.replace('IGD.LD1.ETH', 'LAN'); }).join(', ') || '未绑定';
			return E('tr', {}, [
				E('td', { 'class': 'mp-mono' }, String(w.row_no)),
				E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, w.wanc_name || w.view_name),
				E('td', {}, badge(w.mode_label, isBridge ? 'info' : 'ok')),
				E('td', { 'class': 'mp-mono' }, (w.vlan_id === '-1' || !w.vlan_id) ? '透传' : ('VID ' + w.vlan_id + ' / P' + (w.priority || '0'))),
				E('td', {}, w.str_serv_list || '-'),
				E('td', {}, w.ip_mode === '3' ? 'IPv4/v6' : (w.ip_mode === '2' ? 'IPv6' : 'IPv4')),
				E('td', { 'class': 'mp-mono' }, portNames),
				E('td', {}, w.enable === '1' ? badge('启用', 'ok') : badge('停用', 'mute')),
				E('td', { style: 'white-space:nowrap;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-action',
						style: 'margin-right:4px;padding:2px 8px;font-size:12px;',
						'click': function () { self.openWanEditor(w); }
					}, '编辑'),
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						style: 'margin-right:4px;padding:2px 8px;font-size:12px;',
						'click': ui.createHandlerFn(self, function () {
							var targetMode = isBridge ? 'pppoe' : 'bridge';
							var label = isBridge ? 'PPPoE 路由模式' : '桥接模式';
							if (!window.confirm('确认将接口 ' + w.wanc_name + ' 切换为【' + label + '】？\n切换前会自动备份快照；若切路由需确保已填宽带账号密码，生效需重启光猫。')) return;
							return callApi('admin_wan_upsert', {
								is_new: false, row_no: w.row_no, wanc_name: w.wanc_name, enable: w.enable,
								mode: targetMode, serv_list: w.str_serv_list || 'INTERNET',
								vlan_id: w.vlan_id, priority: w.priority, ip_mode: w.ip_mode,
								is_nat: targetMode === 'bridge' ? '0' : '1', igmp_proxy: w.igmp_proxy,
								ppp_mtu: w.ppp_mtu || '1492', bound_ports: w.bound_ports || [],
								save_flash: true
							}).then(function (r) {
								ui.addNotification(null, E('p', r.ok ? ('已切换并写入闪存（自动快照: ' + r.snapshot_id + '），请重启光猫生效。') : ('切换失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
								return self.refreshAdmin();
							});
						})
					}, isBridge ? '切路由' : '切桥接'),
					E('button', {
						'class': 'cbi-button cbi-button-reset',
						style: 'padding:2px 8px;font-size:12px;',
						'click': ui.createHandlerFn(self, function () {
							if (!window.confirm('高危操作：确认删除 WAN 接口 ' + w.wanc_name + '？删除前会自动保留快照。')) return;
							return callApi('admin_wan_del', { row_no: w.row_no, save_flash: true }).then(function (r) {
								ui.addNotification(null, E('p', r.ok ? ('已删除接口并保存闪存（快照: ' + r.snapshot_id + '），重启光猫后生效。') : ('删除失败: ' + (r.error || ''))), r.ok ? 'warning' : 'danger');
								return self.refreshAdmin();
							});
						})
					}, '删除')
				])
			]);
		});

		var wanCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, 'WAN 连接列表'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function () { self.openWanEditor(null); }
					}, '新建 WAN 接口'),
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': ui.createHandlerFn(this, function () { return self.refreshAdmin(); })
					}, '重新读取')
				])
			]),
			E('div', { 'class': 'mp-note' }, '任何新建、删除或桥接/路由切换操作前均会自动保存一份配置快照。修改 WAN 后需保存闪存并重启光猫重建底层虚拟网卡生效。'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '#'), E('th', {}, '连接名称'), E('th', {}, '连接模式'), E('th', {}, 'VLAN / 802.1p'),
					E('th', {}, '业务类型'), E('th', {}, 'IP 协议'), E('th', {}, '绑定网口'), E('th', {}, '状态'), E('th', {}, '操作')
				])),
				E('tbody', {}, wanRows.length ? wanRows : [E('tr', {}, [E('td', { colspan: 9, style: 'text-align:center;opacity:.65;' }, '暂无 WAN 接口')])])
			])
		]);

		// WAN create / edit form card
		var editCard = '';
		if (this.wanForm) {
			var f = this.wanForm;
			var allPorts = [
				{ id: 'IGD.LD1.ETH1', label: 'LAN1 (eth0)' },
				{ id: 'IGD.LD1.ETH2', label: 'LAN2 (eth1)' },
				{ id: 'IGD.LD1.ETH3', label: 'LAN3 (eth2)' },
				{ id: 'IGD.LD1.ETH4', label: 'LAN4 (eth3)' }
			];
			var portChecks = allPorts.map(function (pt) {
				var chk = E('input', { type: 'checkbox', value: pt.id, 'class': 'mp-wan-port' });
				if (f.bound_ports.indexOf(pt.id) >= 0) chk.checked = true;
				return E('label', { style: 'display:inline-flex;align-items:center;gap:4px;margin-right:12px;' }, [chk, pt.label]);
			});

			editCard = E('div', { 'class': 'mp-card', style: 'border-color:#2563eb;' }, [
				E('h4', {}, f.is_new ? '新建 WAN 接口' : ('编辑 WAN 接口 #' + f.row_no + ' (' + f.wanc_name + ')')),
				E('div', { 'class': 'mp-form-grid' }, [
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '连接名称（留空自动生成）'),
						E('input', { id: 'wf-name', type: 'text', value: f.wanc_name, placeholder: '如 1_INTERNET_B_VID_41' })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '连接模式'),
						E('select', { id: 'wf-mode' }, [
							E('option', { value: 'bridge', selected: f.mode === 'bridge' ? 'selected' : null }, '桥接 (Bridge)'),
							E('option', { value: 'pppoe', selected: f.mode === 'pppoe' ? 'selected' : null }, 'PPPoE 路由'),
							E('option', { value: 'dhcp', selected: f.mode === 'dhcp' ? 'selected' : null }, 'IPoE / DHCP 路由')
						])
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '业务类型'),
						E('select', { id: 'wf-serv' }, [
							E('option', { value: 'INTERNET', selected: f.serv_list === 'INTERNET' ? 'selected' : null }, 'INTERNET (上网)'),
							E('option', { value: 'OTHER', selected: f.serv_list === 'OTHER' ? 'selected' : null }, 'OTHER (IPTV/其他)'),
							E('option', { value: 'TR069', selected: f.serv_list === 'TR069' ? 'selected' : null }, 'TR069'),
							E('option', { value: 'VOICE', selected: f.serv_list === 'VOICE' ? 'selected' : null }, 'VOICE (语音)')
						])
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'VLAN ID（-1 为透传）'),
						E('input', { id: 'wf-vid', type: 'text', value: f.vlan_id })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '802.1p 优先级 (0-7)'),
						E('input', { id: 'wf-prio', type: 'text', value: f.priority })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'IP 协议模式'),
						E('select', { id: 'wf-ipmode' }, [
							E('option', { value: '3', selected: f.ip_mode === '3' ? 'selected' : null }, 'IPv4 / IPv6 双栈'),
							E('option', { value: '1', selected: f.ip_mode === '1' ? 'selected' : null }, '仅 IPv4'),
							E('option', { value: '2', selected: f.ip_mode === '2' ? 'selected' : null }, '仅 IPv6')
						])
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '启用状态'),
						E('select', { id: 'wf-enable' }, [
							E('option', { value: '1', selected: f.enable === '1' ? 'selected' : null }, '启用'),
							E('option', { value: '0', selected: f.enable === '0' ? 'selected' : null }, '停用')
						])
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'MTU'),
						E('input', { id: 'wf-mtu', type: 'text', value: f.ppp_mtu })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'PPPoE 宽带账号（路由模式选填，留空不改）'),
						E('input', { id: 'wf-user', type: 'text', value: f.ppp_user, placeholder: '留空保持原值' })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'PPPoE 宽带密码（留空不改）'),
						E('input', { id: 'wf-pass', type: 'password', value: '', placeholder: '留空保持原值' })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'IGMP / MLD 组播代理'),
						E('select', { id: 'wf-igmp' }, [
							E('option', { value: '1', selected: f.igmp_proxy !== '0' ? 'selected' : null }, '开启'),
							E('option', { value: '0', selected: f.igmp_proxy === '0' ? 'selected' : null }, '关闭')
						])
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, 'PPPoE 桥接穿透'),
						E('select', { id: 'wf-pt' }, [
							E('option', { value: '0', selected: f.ppp_passthrough !== '1' ? 'selected' : null }, '关闭'),
							E('option', { value: '1', selected: f.ppp_passthrough === '1' ? 'selected' : null }, '开启')
						])
					])
				]),
				E('div', { 'class': 'mp-row' }, [E('strong', {}, '绑定物理网口：')].concat(portChecks)),
				E('div', { 'class': 'mp-row', style: 'margin-top:8px;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': ui.createHandlerFn(this, function () {
							var checked = [];
							var els = document.querySelectorAll('.mp-wan-port');
							for (var i = 0; i < els.length; i++) {
								if (els[i].checked) checked.push(els[i].value);
							}
							var payload = {
								is_new: f.is_new,
								row_no: f.row_no,
								wanc_name: document.getElementById('wf-name').value,
								mode: document.getElementById('wf-mode').value,
								serv_list: document.getElementById('wf-serv').value,
								vlan_id: document.getElementById('wf-vid').value,
								priority: document.getElementById('wf-prio').value,
								ip_mode: document.getElementById('wf-ipmode').value,
								enable: document.getElementById('wf-enable').value,
								ppp_mtu: document.getElementById('wf-mtu').value,
								ppp_user: document.getElementById('wf-user').value,
								ppp_pass: document.getElementById('wf-pass').value,
								igmp_proxy: document.getElementById('wf-igmp').value,
								ppp_passthrough: document.getElementById('wf-pt').value,
								bound_ports: checked,
								save_flash: true
							};
							if (!window.confirm('确认提交该 WAN 接口配置并保存到光猫闪存？（提交前会自动创建备份快照）')) return;
							return callApi('admin_wan_upsert', payload).then(function (r) {
								ui.addNotification(null, E('p', r.ok ? (r.note + '（快照: ' + r.snapshot_id + '）') : ('提交失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
								if (r.ok) self.wanForm = null;
								return self.refreshAdmin();
							});
						})
					}, '提交并保存闪存'),
					E('button', {
						'class': 'cbi-button',
						'click': function () { self.wanForm = null; self.rerenderTabBody(); }
					}, '取消')
				])
			]);
		}

		// VLAN Binding table
		var vlanCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '端口 VLAN 绑定 (VLANBIND)'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '行号'), E('th', {}, 'LAN 口'), E('th', {}, '绑定模式'), E('th', {}, 'VLAN 映射规则（如 41/41,43/43）'), E('th', {}, '操作')])),
				E('tbody', {}, vlans.length === 0
					? [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;' }, '暂无 VLAN 绑定项')])]
					: vlans.map(function (v) {
						var modeId = 'vb-mode-' + v.no;
						var ruleId = 'vb-rule-' + v.no;
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, String(v.no)),
							E('td', { 'class': 'mp-mono' }, (v.fields.LANName || '').replace('IGD.LD1.ETH', 'LAN')),
							E('td', {}, E('select', { id: modeId }, [
								E('option', { value: '0', selected: v.fields.BindingMode !== '1' ? 'selected' : null }, '端口绑定 (0)'),
								E('option', { value: '1', selected: v.fields.BindingMode === '1' ? 'selected' : null }, 'VLAN 绑定 (1)')
							])),
							E('td', {}, E('input', { id: ruleId, type: 'text', value: v.fields.BindingRule || '', placeholder: '例如 41/41,43/43', style: 'width:220px;' })),
							E('td', {}, E('button', {
								'class': 'cbi-button cbi-button-apply',
								'click': ui.createHandlerFn(self, function () {
									return callApi('admin_vlan_bind', {
										row_no: v.no,
										mode: document.getElementById(modeId).value,
										rule: document.getElementById(ruleId).value,
										save_flash: true
									}).then(function (r) {
										ui.addNotification(null, E('p', r.ok ? 'VLAN 绑定已保存。' : ('保存失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
										return self.refreshAdmin();
									});
								})
							}, '保存'))
						]);
					}))
			])
		]);

		return E('div', {}, [wanCard, editCard, vlanCard]);
	},

	// ======================== TAB 3: REGISTRATION & PON ========================
	renderTabReg: function () {
		var self = this;
		var adm = this.lastAdmin || {};
		var gpon = adm.gpon_cfg || {};
		var pdt = adm.pdt_user || {};
		var dev = adm.dev_info || {};
		var m = (this.lastStatus && this.lastStatus.metrics) || {};

		var curLoid = pdt.UserName || '';
		var dispLoid = self.showLoidPlain ? (curLoid || '-') : maskSecret(curLoid);

		var infoCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '当前光路与设备注册状态'),
				E('button', {
					'class': 'cbi-button',
					'click': function () { self.showLoidPlain = !self.showLoidPlain; self.rerenderTabBody(); }
				}, self.showLoidPlain ? '隐藏明文注册码' : '显示明文注册码')
			]),
			E('table', { 'class': 'mp-table' }, [
				E('tbody', {}, [
					E('tr', {}, [
						E('th', { style: 'width:170px;' }, 'PON 注册状态'),
						E('td', {}, badge(m.pon_status || '-', (m.pon_status && m.pon_status.indexOf('Registered') >= 0) ? 'ok' : 'warn')),
						E('th', { style: 'width:170px;' }, '业务注册状态 (Status / Result)'),
						E('td', { 'class': 'mp-mono' }, 'Status=' + (pdt.Status || '-') + ' / Result=' + (pdt.Result || '-') + ' / LoidState=' + (gpon.LoidState || '-'))
					]),
					E('tr', {}, [
						E('th', {}, '当前宽带识别码 (LOID)'),
						E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, dispLoid),
						E('th', {}, 'GPON RegisterID'),
						E('td', { 'class': 'mp-mono' }, self.showLoidPlain ? (gpon.RegisterID || '-') : maskSecret(gpon.RegisterID || ''))
					]),
					E('tr', {}, [
						E('th', {}, 'PON Vendor ID / Specific'),
						E('td', { 'class': 'mp-mono' }, (gpon.Vendor_ID || '-') + ' / ' + (gpon.Vendor_Specific || '-')),
						E('th', {}, '设备 SN'),
						E('td', { 'class': 'mp-mono' }, dev.SerialNumber || '-')
					]),
					E('tr', {}, [
						E('th', {}, '收光 / 发光功率'),
						E('td', { 'class': 'mp-mono' }, (m.opt_rx_dbm || '-') + ' dBm / ' + (m.opt_tx_dbm || '-') + ' dBm'),
						E('th', {}, '光模块温度 / 供电 / 偏置'),
						E('td', { 'class': 'mp-mono' }, (m.opt_temp_c || '-') + '°C / ' + (m.opt_volt_v || '-') + 'V / ' + (m.opt_bias_ma || '-') + 'mA')
					])
				])
			])
		]);

		var formCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '填写 / 修改设备注册码 (GPONCFG / PDTCTUSERINFO)'),
			E('div', { 'class': 'mp-note' }, '高危项：仅在更换光猫、重新认证或核对注册码时修改。留空字段将保持原值不变；提交前自动备份快照。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '设备注册码 / LOID（宽带识别码）'),
					E('input', { id: 'reg-loid', type: 'text', placeholder: '留空保持原值' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'LOID 认证密码（无密码可留空）'),
					E('input', { id: 'reg-loidpwd', type: 'password', placeholder: '留空保持原值' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'GPON Password (PLOAM 密码)'),
					E('input', { id: 'reg-gponpwd', type: 'password', placeholder: '留空保持原值' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'GPON RegisterID'),
					E('input', { id: 'reg-regid', type: 'text', placeholder: '留空保持原值' })
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						var payload = {
							loid: document.getElementById('reg-loid').value,
							loid_pwd: document.getElementById('reg-loidpwd').value,
							gpon_pwd: document.getElementById('reg-gponpwd').value,
							register_id: document.getElementById('reg-regid').value,
							save_flash: true
						};
						if (!payload.loid && !payload.loid_pwd && !payload.gpon_pwd && !payload.register_id) {
							ui.addNotification(null, E('p', '请至少填写一项需要修改的注册参数。'), 'warning');
							return;
						}
						if (!window.confirm('高危操作：修改 LOID / PON 认证码可能导致光猫离线需重新注册。确认写入并保存到闪存？')) return;
						return callApi('admin_reg_update', payload).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? ('注册参数已写入闪存（自动快照: ' + r.snapshot_id + '），重启光猫生效。') : ('写入失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '保存注册参数至闪存')
			])
		]);

		var kg = adm.kernel_gate || {};
		var dcLive = (kg.dnscheat_enable !== undefined) ? kg.dnscheat_enable : (m.dnscheat_enable || 0);
		var urLive = (kg.url_redir_enable !== undefined) ? kg.url_redir_enable : (m.url_redir_enable || 0);
		var regHealthy = (pdt.Status === '1' && pdt.Result === '1' && dcLive === 0 && urLive === 0);

		var gateCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '未注册强制跳转门控状态 (dnscheat / PDTCTUSERINFO)'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						if (!window.confirm('确认将 PDTCTUSERINFO 标记为已完成注册（Status=1, Result=1, FirstRegisted=2, ForceFirstRegisted=2, tForcePushFlg=0），同时将内核 g_DnsCheatEnable 与 urlRedir_enable 强制归零并保存闪存？')) return;
						return callApi('admin_reg_fix_gate').then(function (r) {
							ui.addNotification(null, E('p', r.ok ? ('注册门控已修复并归零（快照: ' + r.snapshot_id + '）。') : ('修复失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '一键修复已注册状态并关闭强跳')
			]),
			E('div', { 'class': 'mp-note' }, '若删除 TR069 前光猫未完成首次注册，cspd 会置位内核 g_DnsCheatEnable=1，在桥接 PPPoE 模式下直接劫持所有明文 UDP-53 指向 192.168.1.1 弹出注册页。'),
			E('table', { 'class': 'mp-table' }, [
				E('tbody', {}, [
					E('tr', {}, [
						E('th', { style: 'width:185px;' }, '内核 g_DnsCheatEnable'),
						E('td', {}, dcLive === 1 ? badge('1 (劫持已激活)', 'bad') : badge('0 (已关闭)', 'ok')),
						E('th', { style: 'width:185px;' }, '/proc/urlRedir_enable'),
						E('td', {}, urLive === 1 ? badge('1 (HTTP 强跳激活)', 'bad') : badge('0 (已关闭)', 'ok'))
					]),
					E('tr', {}, [
						E('th', {}, 'FirstRegisted / ForceFirstRegisted'),
						E('td', { 'class': 'mp-mono' }, (pdt.FirstRegisted || '-') + ' / ' + (pdt.ForceFirstRegisted || '-')),
						E('th', {}, 'tForcePushFlg / 综合判定'),
						E('td', {}, [E('span', { 'class': 'mp-mono', style: 'margin-right:8px;' }, pdt.tForcePushFlg || '0'), badge(regHealthy ? '正常 (无强跳风险)' : '异常 (建议修复)', regHealthy ? 'ok' : 'warn')])
					])
				])
			])
		]);

		return E('div', {}, [infoCard, gateCard, formCard]);
	},

	// ======================== TAB 4: LAN & SECURITY ========================
	renderTabLanSec: function () {
		var self = this;
		var adm = this.lastAdmin || {};
		var land = adm.land || {};
		var dhHost = adm.dhcps_host || {};
		var dhPool = adm.dhcps_pool0 || {};
		var v6 = adm.ipv6_ctrl || {};
		var mgt = adm.mgt_server || {};
		var auths = adm.dev_auth || [];
		var tel = adm.telnet_cfg || {};
		var dmz = adm.fw_dmz || {};
		var upnp = adm.upnp_cfg || {};
		var ports = adm.eth_ports || [];
		var ff = adm.fastforward || {};

		var tr069Card = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, 'TR069 远程管理管控 (MgtServer)'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'TR069 总开关'),
					E('select', { id: 'sec-tr-en' }, [
						E('option', { value: '0', selected: mgt.Tr069Enable !== '1' ? 'selected' : null }, '关闭 (推荐)'),
						E('option', { value: '1', selected: mgt.Tr069Enable === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '周期主动上报 (PeriodicInform)'),
					E('select', { id: 'sec-tr-inf' }, [
						E('option', { value: '0', selected: mgt.PeriodicInformEnable !== '1' ? 'selected' : null }, '关闭'),
						E('option', { value: '1', selected: mgt.PeriodicInformEnable === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '允许远程固件升级'),
					E('select', { id: 'sec-tr-upg' }, [
						E('option', { value: '0', selected: mgt.UpgradesManaged !== '1' ? 'selected' : null }, '禁止'),
						E('option', { value: '1', selected: mgt.UpgradesManaged === '1' ? 'selected' : null }, '允许')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'ACS 服务器地址 (URL)'),
					E('input', { id: 'sec-tr-url', type: 'text', value: mgt.URL || '' })
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_lansec', {
							section: 'tr069',
							tr069_enable: document.getElementById('sec-tr-en').value,
							periodic_inform: document.getElementById('sec-tr-inf').value,
							upgrades_managed: document.getElementById('sec-tr-upg').value,
							acs_url: document.getElementById('sec-tr-url').value,
							save_flash: true
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? 'TR069 配置已保存闪存。' : ('保存失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '保存 TR069 设置'),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_lansec', {
							section: 'tr069', tr069_enable: '0', periodic_inform: '0',
							upgrades_managed: '0', acs_url: 'http://127.0.0.1:9999', save_flash: true
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? '已一键封堵 TR069 并将 ACS 指向回环地址。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '一键封堵 TR069')
			])
		]);

		var authCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '光猫管理员账户与 Telnet'),
			E('table', { 'class': 'mp-table', style: 'margin-bottom:10px;' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '行号'), E('th', {}, '权限级别'), E('th', {}, '状态'), E('th', {}, '新密码（留空不改）'), E('th', {}, '操作')])),
				E('tbody', {}, auths.slice(0, 2).map(function (a) {
					var role = a.fields.Level === '1' ? '超级管理员 (Level 1)' : '普通用户 (Level 2)';
					var enId = 'auth-en-' + a.no;
					var pwId = 'auth-pw-' + a.no;
					return E('tr', {}, [
						E('td', { 'class': 'mp-mono' }, String(a.no)),
						E('td', {}, role),
						E('td', {}, E('select', { id: enId }, [
							E('option', { value: '1', selected: a.fields.Enable === '1' ? 'selected' : null }, '启用'),
							E('option', { value: '0', selected: a.fields.Enable !== '1' ? 'selected' : null }, '禁用')
						])),
						E('td', {}, E('input', { id: pwId, type: 'password', placeholder: '输入新密码', style: 'width:160px;' })),
						E('td', {}, E('button', {
							'class': 'cbi-button cbi-button-apply',
							'click': ui.createHandlerFn(self, function () {
								var pw = document.getElementById(pwId).value;
								if (pw && !window.confirm('确认修改 ' + role + ' 的 Web 登录密码并保存闪存？')) return;
								return callApi('admin_lansec', {
									section: 'auth', auth_row_no: a.no,
									auth_enable: document.getElementById(enId).value,
									auth_pass: pw, save_flash: true
								}).then(function (r) {
									ui.addNotification(null, E('p', r.ok ? '账户设置已保存闪存。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
									return self.refreshAdmin();
								});
							})
						}, '应用'))
					]);
				}))
			]),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'LAN 侧 Telnet'),
					E('select', { id: 'tel-lan' }, [
						E('option', { value: '1', selected: tel.Lan_Enable === '1' ? 'selected' : null }, '开启 (本面板依赖)'),
						E('option', { value: '0', selected: tel.Lan_Enable !== '1' ? 'selected' : null }, '关闭')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'WAN 侧 Telnet'),
					E('select', { id: 'tel-wan' }, [
						E('option', { value: '0', selected: tel.Wan_Enable !== '1' ? 'selected' : null }, '关闭 (安全)'),
						E('option', { value: '1', selected: tel.Wan_Enable === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'Telnet 超时时间 (秒)'),
					E('input', { id: 'tel-exit', type: 'text', value: tel.ExitTime || '999999' })
				])
			]),
			E('div', { style: 'border-top:1px dashed rgba(148,163,184,.35);margin:10px 0;padding-top:10px;' }, [
				E('div', { 'class': 'mp-row', style: 'justify-content:space-between;margin-bottom:6px;' }, [
					E('strong', { style: 'font-size:12.5px;' }, '永久固化 Telnet（写入光猫闪存，防重启或 OLT 下发后关闭）'),
					tel.Lan_Enable === '1'
						? badge('当前 LAN Telnet 已开启 · 超时 ' + (tel.ExitTime || '-') + 's', 'ok')
						: badge('当前 LAN Telnet 未固化', 'warn')
				]),
				E('div', {
					style: 'padding:8px 11px;border-radius:6px;margin-bottom:8px;border:1px solid rgba(220,38,38,.45);background:rgba(220,38,38,.08);font-size:12px;line-height:1.55;'
				}, [
					E('strong', { style: 'color:#dc2626;' }, '防失联提醒：'),
					'如果你当前是通过 ', E('code', {}, 'zteOnu'), ' 等工厂模式工具获取的', E('strong', {}, '临时动态账号密码'), '连入，光猫重启后临时密码会失效！固化时',
					E('strong', {}, '必须同时填写下方的永久用户名/密码（或点击「填入常用默认 root / Zte521」）'), '；仅保存开关不会修改光猫原有密码，重启后将无法登录。'
				]),
				E('div', { 'class': 'mp-note', style: 'margin-bottom:8px;' },
					'按当前光猫 TelnetCfg 表结构自动下发 Lan_Enable=1、防超时、最大连接数、安全等级及写闪存（若固件含 TS_Enable / Lan_EnableAfterOlt 也会一并固化；WAN 侧保持关闭）。'),
				E('div', { 'class': 'mp-form-grid' }, [
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '永久 Telnet 用户名'),
						E('input', { id: 'tel-persist-user', type: 'text', placeholder: '例如 root（留空则不改当前用户名）' })
					]),
					E('div', { 'class': 'mp-field' }, [
						E('label', {}, '永久 Telnet 密码（临时登录必设新密码）'),
						E('input', { id: 'tel-persist-pass', type: 'password', placeholder: '输入自定义永久密码或点下方预设' })
					])
				]),
				E('div', { 'class': 'mp-row', style: 'margin-top:4px;margin-bottom:8px;flex-wrap:wrap;gap:12px;' }, [
					E('button', {
						'class': 'cbi-button',
						style: 'padding:2px 8px;font-size:12px;',
						'click': function () {
							document.getElementById('tel-persist-user').value = 'root';
							var passEl = document.getElementById('tel-persist-pass');
							passEl.value = 'Zte521';
							passEl.style.borderColor = '';
							var keepEl = document.getElementById('tel-persist-keep');
							if (keepEl) keepEl.checked = false;
						}
					}, '填入常用默认 (root / Zte521)'),
					E('label', { style: 'display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;' }, [
						E('input', { id: 'tel-persist-show', type: 'checkbox', 'change': function (ev) {
							var el = document.getElementById('tel-persist-pass');
							if (el) el.type = ev.target.checked ? 'text' : 'password';
						} }),
						'显示密码'
					]),
					E('label', { style: 'display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;' }, [
						E('input', { id: 'tel-persist-sync', type: 'checkbox', checked: 'checked' }),
						'自动同步新账密到本面板「连接设置」（防重启失联）'
					]),
					E('label', { style: 'display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;' }, [
						E('input', { id: 'tel-persist-keep', type: 'checkbox' }),
						'我确认光猫已有固定永久密码，本次仅固化开关（保留原密码不改）'
					])
				]),
				E('div', { 'class': 'mp-row' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': ui.createHandlerFn(this, function () {
							var pUser = document.getElementById('tel-persist-user').value.trim();
							var passEl = document.getElementById('tel-persist-pass');
							var pPass = passEl.value.trim();
							var pSync = !!document.getElementById('tel-persist-sync').checked;
							var keepExisting = !!document.getElementById('tel-persist-keep').checked;
							var exitVal = document.getElementById('tel-exit').value.trim() || '999999';
							if (!pPass && !keepExisting) {
								passEl.style.borderColor = '#dc2626';
								passEl.focus();
								ui.addNotification(null, E('p',
									'请先填写要固化的永久 Telnet 密码（或点击「填入常用默认 (root / Zte521)」）！如果当前使用工厂模式临时密码，留空直接固化会导致重启后失联；如确认光猫已有固定密码无需修改，请先勾选「我确认光猫已有固定永久密码，本次仅固化开关」。'
								), 'danger');
								return;
							}
							passEl.style.borderColor = '';
							var msg = '确认一键固化永久 Telnet 并写入光猫闪存？\n' +
								'• 操作前自动创建配置快照备份\n' +
								'• 固化 LAN 侧永久开启、防超时及连接数上限（WAN 侧保持关闭）\n';
							if (pUser || pPass) {
								msg += '• 同步固化 Telnet 凭据：用户名 ' + (pUser || '(保持不变)') +
									'，密码 ' + (pPass ? '已设定新密码' : '(保持不变)') +
									(pSync ? '，并自动同步面板配置' : '') + '\n';
							} else {
								msg += '• 已勾选保留原密码：本次只固化开关与超时参数，不修改现有账号密码。\n';
							}
							if (!window.confirm(msg)) return;
							return callApi('admin_lansec', {
								section: 'telnet_persist',
								telnet_user: pUser,
								telnet_pass: pPass,
								telnet_exit_time: exitVal,
								telnet_wan_enable: '0',
								telnet_sync_panel: pSync,
								save_flash: true
							}).then(function (r) {
								if (r && r.ok) {
									var resetEl = document.getElementById('tel-persist-pass');
									if (resetEl) resetEl.value = '';
									var fieldsTxt = Array.isArray(r.applied_fields) && r.applied_fields.length
										? ('写入字段：' + r.applied_fields.join(', '))
										: '已写入闪存';
									var syncTxt = r.panel_synced ? '；本面板连接凭据已同步更新' : '';
									var snapTxt = r.snapshot_id ? ('（快照: ' + r.snapshot_id + '）') : '';
									ui.addNotification(null, E('p', '永久 Telnet 已固化并保存闪存！' + fieldsTxt + syncTxt + snapTxt), 'info');
									if (r.panel_synced) {
										callApi('cfg_get').then(function (cr) {
											if (cr && cr.ok && cr.config) {
												self.lastConfig = cr.config;
												self.syncCfgFormFromServer(cr.config);
											}
										});
									}
								} else {
									ui.addNotification(null, E('p', '固化失败: ' + ((r && r.error) || '未知错误')), 'danger');
								}
								return self.refreshAdmin();
							});
						})
					}, '一键固化永久 Telnet (写闪存)'),
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': ui.createHandlerFn(this, function () {
							var lanEn = document.getElementById('tel-lan').value;
							if (lanEn === '0' && !window.confirm('警告：关闭 LAN 侧 Telnet 后本控制面板将无法继续连接光猫！确认关闭？')) return;
							return callApi('admin_lansec', {
								section: 'telnet', telnet_lan_enable: lanEn,
								telnet_wan_enable: document.getElementById('tel-wan').value,
								telnet_exit_time: document.getElementById('tel-exit').value,
								save_flash: true
							}).then(function (r) {
								ui.addNotification(null, E('p', r.ok ? 'Telnet 基础开关设置已保存闪存。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
								return self.refreshAdmin();
							});
						})
					}, '保存基础开关 / 超时')
				])
			])
		]);

		var lanDhcpCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, 'LAN 管理地址 / DHCP / IPv6'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '光猫管理 IP (LAND)'),
					E('input', { id: 'lan-ip', type: 'text', value: land.IPAddr || '192.168.1.1' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '子网掩码'),
					E('input', { id: 'lan-mask', type: 'text', value: land.NetMask || '255.255.255.0' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'IPv6 控制模式'),
					E('select', { id: 'v6-mode' }, [
						E('option', { value: '3', selected: v6.IPMode === '3' ? 'selected' : null }, '双栈 (3)'),
						E('option', { value: '1', selected: v6.IPMode === '1' ? 'selected' : null }, '仅 IPv4 (1)'),
						E('option', { value: '2', selected: v6.IPMode === '2' ? 'selected' : null }, '仅 IPv6 (2)')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'DHCP 服务端开关'),
					E('select', { id: 'dh-en' }, [
						E('option', { value: '0', selected: (dhHost.Enable || dhPool.Enable) !== '1' ? 'selected' : null }, '关闭 (桥接推荐)'),
						E('option', { value: '1', selected: (dhHost.Enable || dhPool.Enable) === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'DHCP 起始地址'),
					E('input', { id: 'dh-min', type: 'text', value: dhPool.MinAddress || '192.168.1.61' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'DHCP 结束地址'),
					E('input', { id: 'dh-max', type: 'text', value: dhPool.MaxAddress || '192.168.1.70' })
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						var ip = document.getElementById('lan-ip').value;
						if (ip !== (land.IPAddr || '192.168.1.1')) {
							if (!window.confirm('警告：修改光猫管理 IP 为 ' + ip + ' 后需同步调整软路由网段才能重连。确认修改？')) return;
						}
						return callApi('admin_lansec', {
							section: 'lan', ip_addr: ip, netmask: document.getElementById('lan-mask').value, save_flash: true
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? 'LAN 管理 IP 已保存（重启生效）。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '保存管理 IP'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_lansec', {
							section: 'dhcp', dhcp_enable: document.getElementById('dh-en').value,
							min_addr: document.getElementById('dh-min').value,
							max_addr: document.getElementById('dh-max').value, save_flash: true
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? 'DHCP 配置已保存。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '保存 DHCP'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_lansec', {
							section: 'ipv6', ipv6_mode: document.getElementById('v6-mode').value, save_flash: true
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? 'IPv6 模式已保存。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '保存 IPv6')
			])
		]);

		var netMiscCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, 'DMZ / UPnP 与硬件快转开关'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'DMZ 开关'),
					E('select', { id: 'dmz-en' }, [
						E('option', { value: '0', selected: dmz.Enable !== '1' ? 'selected' : null }, '关闭'),
						E('option', { value: '1', selected: dmz.Enable === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'DMZ 内网主机 IP'),
					E('input', { id: 'dmz-ip', type: 'text', value: dmz.InternalHost || '0.0.0.0' })
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'UPnP 开关'),
					E('select', { id: 'upnp-en' }, [
						E('option', { value: '0', selected: upnp.EnableUPnPIGD !== '1' ? 'selected' : null }, '关闭'),
						E('option', { value: '1', selected: upnp.EnableUPnPIGD === '1' ? 'selected' : null }, '开启')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'FFE 硬件快转'),
					E('select', { id: 'ff-ffe' }, [
						E('option', { value: '1', selected: ff.ffe_power !== '0' ? 'selected' : null }, '开启 (默认)'),
						E('option', { value: '0', selected: ff.ffe_power === '0' ? 'selected' : null }, '关闭')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'HFF 硬件快转'),
					E('select', { id: 'ff-hff' }, [
						E('option', { value: '1', selected: ff.hff_power !== '0' ? 'selected' : null }, '开启 (默认)'),
						E('option', { value: '0', selected: ff.hff_power === '0' ? 'selected' : null }, '关闭')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '桥接快转 (bridge_power)'),
					E('select', { id: 'ff-br' }, [
						E('option', { value: '1', selected: ff.bridge_power !== '0' ? 'selected' : null }, '开启 (默认)'),
						E('option', { value: '0', selected: ff.bridge_power === '0' ? 'selected' : null }, '关闭')
					])
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return Promise.all([
							callApi('admin_lansec', { section: 'dmz', dmz_enable: document.getElementById('dmz-en').value, dmz_host: document.getElementById('dmz-ip').value, save_flash: false }),
							callApi('admin_lansec', { section: 'upnp', upnp_enable: document.getElementById('upnp-en').value, save_flash: true })
						]).then(function () {
							ui.addNotification(null, E('p', 'DMZ 与 UPnP 配置已保存。'), 'info');
							return self.refreshAdmin();
						});
					})
				}, '保存 DMZ / UPnP'),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_lansec', {
							section: 'fastforward',
							ffe_power: document.getElementById('ff-ffe').value,
							hff_power: document.getElementById('ff-hff').value,
							bridge_power: document.getElementById('ff-br').value
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? '快转开关已实时更新（重启后自动恢复默认）。' : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '应用快转开关')
			])
		]);

		var ethCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '物理网口控制 (EthPortConfProduct)'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '网口'), E('th', {}, '接口名'), E('th', {}, '启用'), E('th', {}, '端口隔离'), E('th', {}, '操作')])),
				E('tbody', {}, ports.map(function (p) {
					var enId = 'ep-en-' + p.no;
					var isoId = 'ep-iso-' + p.no;
					return E('tr', {}, [
						E('td', { 'class': 'mp-mono' }, 'LAN' + (p.no + 1)),
						E('td', { 'class': 'mp-mono' }, p.fields.IFName || ('eth' + p.no)),
						E('td', {}, E('select', { id: enId }, [
							E('option', { value: '1', selected: p.fields.Enable === '1' ? 'selected' : null }, '启用'),
							E('option', { value: '0', selected: p.fields.Enable !== '1' ? 'selected' : null }, '禁用')
						])),
						E('td', {}, E('select', { id: isoId }, [
							E('option', { value: '0', selected: p.fields.PortIsolateEn !== '1' ? 'selected' : null }, '关闭'),
							E('option', { value: '1', selected: p.fields.PortIsolateEn === '1' ? 'selected' : null }, '隔离')
						])),
						E('td', {}, E('button', {
							'class': 'cbi-button cbi-button-apply',
							'click': ui.createHandlerFn(self, function () {
								var en = document.getElementById(enId).value;
								if (p.no === 0 && en === '0' && !window.confirm('警告：禁用 LAN1 (eth0) 会直接断开软路由与光猫连接！确认继续？')) return;
								return callApi('admin_lansec', {
									section: 'ethport', port_row_no: p.no,
									port_enable: en, port_isolate: document.getElementById(isoId).value,
									save_flash: true
								}).then(function (r) {
									ui.addNotification(null, E('p', r.ok ? ('LAN' + (p.no + 1) + ' 设置已保存。') : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
									return self.refreshAdmin();
								});
							})
						}, '保存'))
					]);
				}))
			])
		]);

		return E('div', {}, [
			E('div', { 'class': 'mp-grid2' }, [tr069Card, authCard]),
			E('div', { 'class': 'mp-grid2' }, [lanDhcpCard, netMiscCard]),
			ethCard
		]);
	},

	// ======================== TAB 5: TRAFFIC MONITOR ========================
	filterEvents: function (kinds) {
		var q = (this.searchQuery || '').trim().toLowerCase();
		var onlyRisk = this.onlyRisk;
		return (this.lastEvents || []).filter(function (ev) {
			if (kinds && kinds.indexOf(ev.kind) === -1) return false;
			if (onlyRisk && !ev.risk) return false;
			if (q) {
				var hay = [ev.host, ev.url, ev.domain, ev.ua, ev.cookie, ev.sip, ev.dip, ev.app, ev.risk, ev.ips].join(' ').toLowerCase();
				if (hay.indexOf(q) === -1) return false;
			}
			return true;
		});
	},

	renderTabTraffic: function () {
		var self = this;
		var st = this.lastStatus || {};
		var m = st.metrics || {};
		var rs = m.reporter_stat || null;
		var caps = this.lastCaps || {};
		var sum = st.summary || {};
		var cnts = sum.counts || {};
		var t = st.toggles || { enable_http: true, enable_https: true, enable_dns: true, enable_quic: true, enable_osinfo: true, enable_tuple: true };

		var reporterAlert = '';
		if (m.probe_running && rs) {
			var hasErr = !!(rs.last_err && rs.last_err !== '') || (rs.sent_err || 0) > 0 || ((rs.enqueued || 0) > 0 && (rs.sent_ok || 0) === 0);
			var siblings = caps.sibling_vlans || [];
			var unallowedSibs = siblings.filter(function (sv) { return sv.firewall_zone && !sv.rule_allowed; });
			var sibHint = '';
			if (unallowedSibs.length > 0) {
				sibHint = ' · 检测到同物理口 VLAN 子接口（' + unallowedSibs.map(function (sv) { return sv.device + '/' + sv.firewall_zone; }).join(', ') + '）尚未放行回连端口，单线复用场景下可能触发 TCP RST，请前往「连接设置」一键放行。';
			}
			var statSummary = '光猫侧上报统计：已采集 ' + (rs.enqueued || 0) + ' · 成功 ' + (rs.sent_ok || 0) + ' · 重试 ' + (rs.retried || 0) + ' · 失败 ' + (rs.sent_err || 0) + ' · 待发队列 ' + (rs.queue_len || 0);
			if (hasErr) {
				reporterAlert = E('div', { 'class': 'mp-note', style: 'margin-top:8px;margin-bottom:0;border-left:3px solid #dc2626;color:#dc2626;' },
					'光猫 → 软路由回传异常：' + (rs.last_err ? ('最近错误 [' + rs.last_err + '] · ') : '') + statSummary + sibHint);
			} else if ((rs.enqueued || 0) > 0 || (rs.sent_ok || 0) > 0) {
				reporterAlert = E('div', { 'class': 'mp-note', style: 'margin-top:8px;margin-bottom:0;' },
					statSummary + (rs.target ? (' · 目标 ' + rs.target) : ''));
			}
		}

		var ctlCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('strong', {}, '光猫旁路流量监测：'),
					m.probe_running ? badge('运行中 (PID ' + m.probe_pid + ')', 'ok') : badge('已停止', 'mute'),
					E('span', { style: 'font-size:12px;opacity:.75;' }, '内存缓存 ' + (sum.total || 0) + ' 条 · 日志 ' + fmtBytes(sum.log_bytes || 0))
				]),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('button', {
						'class': 'cbi-button ' + (m.probe_running ? 'cbi-button-reset' : 'cbi-button-apply'),
						'disabled': self.probeBusy ? 'disabled' : null,
						'click': ui.createHandlerFn(this, function () {
							if (self.probeBusy) return;
							var stopping = !!m.probe_running;
							self.probeBusy = true;
							self.rerenderTabBody();
							return callApi(stopping ? 'stop' : 'start').then(function (r) {
								ui.addNotification(null, E('p', stopping
									? (r.ok ? '监测探针已停止并卸载驱动。' : ('停止异常: ' + (r.error || '探针或内核模块未能完全停止，请刷新状态核查')))
									: (r.ok ? '光猫监测探针已启动。' : ('启动失败: ' + (r.error || '探针未启动，请前往「连接设置」检查 9900/TCP 回连与防火墙放行')))), r.ok ? 'info' : (stopping ? 'warning' : 'danger'));
								return self.refreshStatusOnly(true);
							}).then(function () {
								self.probeBusy = false;
								self.rerenderTabBody();
							}, function () {
								self.probeBusy = false;
								self.rerenderTabBody();
							});
						})
					}, self.probeBusy ? (m.probe_running ? '正在停止...' : '正在启动...') : (m.probe_running ? '停止监测' : '开启监测')),
					(m.probe_running || self.paused) ? E('button', {
						'class': 'cbi-button',
						'click': function () { self.paused = !self.paused; self.rerenderTabBody(); }
					}, self.paused ? '继续刷新' : '暂停刷新') : '',
					((sum.total || 0) > 0 || (sum.log_bytes || 0) > 0) ? E('button', {
						'class': 'cbi-button',
						'click': ui.createHandlerFn(this, function () {
							return callApi('clear_logs').then(function () { self.lastEvents = []; return self.refreshStatusOnly(false); });
						})
					}, '清空日志') : ''
				])
			]),
			E('div', { 'class': 'mp-toggles', style: 'margin-top:8px;margin-bottom:0;' }, [
				E('span', { style: 'font-weight:600;font-size:12px;' }, '采集项：')
			].concat(
				['enable_http:HTTP明文', 'enable_https:TLS SNI', 'enable_dns:DNS', 'enable_quic:QUIC', 'enable_osinfo:终端画像', 'enable_tuple:五元组'].map(function (item) {
					var sp = item.split(':');
					var chk = E('input', { type: 'checkbox', id: 'tg_' + sp[0] });
					chk.checked = !!t[sp[0]];
					return E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [chk, sp[1]]);
				}),
				[E('button', {
					'class': 'cbi-button cbi-button-action',
					style: 'margin-left:auto;padding:3px 10px;font-size:12px;',
					'click': ui.createHandlerFn(this, function () {
						var payload = {
							enable_http: document.getElementById('tg_enable_http').checked,
							enable_https: document.getElementById('tg_enable_https').checked,
							enable_dns: document.getElementById('tg_enable_dns').checked,
							enable_quic: document.getElementById('tg_enable_quic').checked,
							enable_osinfo: document.getElementById('tg_enable_osinfo').checked,
							enable_tuple: document.getElementById('tg_enable_tuple').checked
						};
						return callApi('toggles', payload).then(function () {
							ui.addNotification(null, E('p', '采集开关已更新。'), 'info');
							return self.refreshStatusOnly(false);
						});
					})
				}, '应用开关')]
			)),
			reporterAlert
		]);

		var subs = [
			{ id: 'http', label: 'HTTP 明文 (' + (cnts.http || 0) + ')' },
			{ id: 'tls', label: 'TLS / QUIC (' + ((cnts.https || 0) + (cnts.quic || 0)) + ')' },
			{ id: 'dns', label: '明文 DNS (' + ((cnts.dns || 0) + (cnts.httpdns || 0)) + ')' },
			{ id: 'risk', label: '敏感参数与 App (' + (cnts.risk || 0) + ')' },
			{ id: 'raw', label: '原始 JSON 与诊断' }
		];
		var subBar = E('div', { 'class': 'mp-subtabs' }, subs.map(function (s) {
			return E('button', {
				'class': 'mp-subtab' + (self.trafficSub === s.id ? ' active' : ''),
				'click': function () { self.trafficSub = s.id; self.rerenderTabBody(); }
			}, s.label);
		}));

		var searchBar = E('div', { 'class': 'mp-row' }, [
			E('input', {
				type: 'text', placeholder: '筛选域名 / IP / UA / App...', value: this.searchQuery, style: 'width:260px;',
				'input': function (ev) { self.searchQuery = ev.target.value; },
				'keydown': function (ev) { if (ev.key === 'Enter') self.rerenderTabBody(); }
			}),
			E('button', { 'class': 'cbi-button cbi-button-action', 'click': function () { self.rerenderTabBody(); } }, '筛选')
		]);

		var content = '';
		if (this.trafficSub === 'http') {
			var evs = this.filterEvents(['http']).slice(0, 120);
			content = E('div', { 'class': 'mp-card' }, [
				searchBar,
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '源 IP'), E('th', {}, '方法 / Host / URL'), E('th', {}, 'User-Agent / Cookie'), E('th', {}, 'App / 风险')])),
					E('tbody', {}, evs.length ? evs.map(function (ev) {
						return E('tr', { 'class': ev.risk ? 'mp-risk-row' : '' }, [
							E('td', { 'class': 'mp-mono' }, fmtTime(ev.ts)),
							E('td', { 'class': 'mp-mono' }, ev.sip || '-'),
							E('td', { 'class': 'mp-mono' }, [badge(fmtMethod(ev.method), 'info'), E('strong', {}, ev.host || ''), E('div', { style: 'opacity:.8;' }, ev.url || '')]),
							E('td', { 'class': 'mp-mono' }, [E('div', {}, ev.ua ? ('UA: ' + ev.ua) : '-'), ev.cookie ? E('div', { style: 'color:#dc2626;' }, 'Cookie: ' + ev.cookie) : '']),
							E('td', {}, [ev.app ? badge(ev.app, 'ok') : '', ev.risk ? badge(ev.risk, 'bad') : ''])
						]);
					}) : [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;padding:16px;' }, '暂无明文 HTTP 记录')])])
				])
			]);
		} else if (this.trafficSub === 'tls') {
			var tevs = this.filterEvents(['https', 'quic', 'tuple']).slice(0, 150);
			content = E('div', { 'class': 'mp-card' }, [
				searchBar,
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '协议'), E('th', {}, '源 → 目的'), E('th', {}, 'SNI 域名'), E('th', {}, '识别应用')])),
					E('tbody', {}, tevs.length ? tevs.map(function (ev) {
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, fmtTime(ev.ts)),
							E('td', {}, badge(ev.kind.toUpperCase(), ev.kind === 'quic' ? 'warn' : 'info')),
							E('td', { 'class': 'mp-mono' }, (ev.sip || '') + ':' + (ev.sport || '') + ' → ' + (ev.dip || '') + ':' + (ev.dport || '')),
							E('td', { 'class': 'mp-mono', style: 'font-weight:600;' }, ev.domain || '-'),
							E('td', {}, ev.app ? badge(ev.app, 'ok') : badge('-', 'mute'))
						]);
					}) : [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;padding:16px;' }, '暂无 TLS / QUIC 记录')])])
				])
			]);
		} else if (this.trafficSub === 'dns') {
			var devs = this.filterEvents(['dns', 'httpdns']).slice(0, 120);
			content = E('div', { 'class': 'mp-card' }, [
				searchBar,
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '类型'), E('th', {}, '客户端 → DNS'), E('th', {}, '查询域名'), E('th', {}, '解析结果 / TTL')])),
					E('tbody', {}, devs.length ? devs.map(function (ev) {
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, fmtTime(ev.ts)),
							E('td', {}, badge(ev.kind.toUpperCase(), 'info')),
							E('td', { 'class': 'mp-mono' }, (ev.sip || '') + ' → ' + (ev.dip || '')),
							E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, ev.domain || '-'),
							E('td', { 'class': 'mp-mono' }, (ev.ips || '-') + (ev.ttl ? (' (TTL=' + ev.ttl + ')') : ''))
						]);
					}) : [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;padding:16px;' }, '暂无明文 DNS 捕获记录')])])
				])
			]);
		} else if (this.trafficSub === 'risk') {
			var leaks = sum.leaks || [];
			var apps = sum.top_apps || [];
			content = E('div', { 'class': 'mp-grid2' }, [
				E('div', { 'class': 'mp-card' }, [
					E('h4', {}, '明文敏感参数记录 (' + leaks.length + ')'),
					E('table', { 'class': 'mp-table' }, [
						E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '标签'), E('th', {}, '域名与片段')])),
						E('tbody', {}, leaks.length ? leaks.slice(0, 40).map(function (l) {
							return E('tr', { 'class': 'mp-risk-row' }, [
								E('td', { 'class': 'mp-mono' }, fmtTime(l.time)),
								E('td', {}, badge(l.tag, 'bad')),
								E('td', { 'class': 'mp-mono' }, (l.host || '') + ' ' + (l.detail || ''))
							]);
						}) : [E('tr', {}, [E('td', { colspan: 3, style: 'text-align:center;opacity:.65;' }, '暂无告警')])])
					])
				]),
				E('div', { 'class': 'mp-card' }, [
					E('h4', {}, '应用识别排行'),
					E('table', { 'class': 'mp-table' }, [
						E('thead', {}, E('tr', {}, [E('th', {}, '应用'), E('th', {}, 'AppID'), E('th', {}, '次数')])),
						E('tbody', {}, apps.length ? apps.map(function (a) {
							return E('tr', {}, [E('td', {}, a.app), E('td', { 'class': 'mp-mono' }, String(a.appid)), E('td', { 'class': 'mp-mono' }, String(a.count))]);
						}) : [E('tr', {}, [E('td', { colspan: 3, style: 'text-align:center;opacity:.65;' }, '暂无记录')])])
					])
				])
			]);
		} else {
			content = E('div', { 'class': 'mp-card' }, [
				E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
					E('h4', { style: 'margin:0;' }, '探针运行诊断与原始数据'),
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': ui.createHandlerFn(this, function () {
							return callApi('diag').then(function (r) {
								self.lastDiag = (r && r.output) ? r.output : JSON.stringify(r, null, 2);
								self.rerenderTabBody();
							});
						})
					}, '拉取光猫探针状态')
				]),
				self.lastDiag ? E('pre', { 'class': 'mp-pre', style: 'margin-bottom:10px;' }, self.lastDiag) : '',
				E('pre', { 'class': 'mp-pre' }, (this.lastEvents || []).slice(0, 30).map(function (e) { return JSON.stringify(e); }).join('\n') || '暂无数据')
			]);
		}

		return E('div', {}, [ctlCard, subBar, content]);
	},

	// ======================== TAB 5b: HOST AUDIT, EXPORT & HW PROFILE ========================
	renderTabAudit: function () {
		var self = this;
		var aud = this.lastAudit || {};
		var msec = aud.msec_probe || {};
		var iso = aud.isolation || {};
		var listeners = aud.listeners || [];
		var daemons = aud.daemons || [];
		var outbound = aud.outbound || [];
		var natRules = aud.leftover_nat || [];
		var advice = aud.advice || [];

		var hw = this.lastHwProfile || {};
		var mtdParts = hw.mtd_parts || [];
		var i2cDevs = hw.i2c_devices || [];

		var catMeta = this.fullAppCatalog || {};
		var cats = catMeta.categories || [];
		var ec = this.expCfg;
		var exp = this.lastExport || {};

		var refreshAudit = function () {
			if (self.auditBusy) return;
			self.auditBusy = true;
			self.rerenderTabBody();
			callApi('audit_host').then(function (r) {
				self.auditBusy = false;
				if (r) self.lastAudit = r;
				if (r && !r.ok && r.error) {
					ui.addNotification(null, E('p', '宿主机安全体检失败: ' + r.error), 'danger');
				}
				self.rerenderTabBody();
			}, function (err) {
				self.auditBusy = false;
				ui.addNotification(null, E('p', '宿主机安全体检异常: ' + String(err)), 'danger');
				self.rerenderTabBody();
			});
		};

		var sevTone = function (s) {
			if (s === 'high') return 'bad';
			if (s === 'warn') return 'warn';
			if (s === 'ok') return 'ok';
			return 'info';
		};

		// ---- Card 1: Host Security Audit & Hidden msec_probe + Router Egress Guard ----
		var auditCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '宿主机安全体检 & 隐藏探针（安全猫）监测'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					aud.ok ? badge('WAN模式: ' + (aud.wan_mode || 'unknown') + ' · INPUT默认: ' + (aud.input_policy || '-'), aud.wan_mode === 'bridge' ? 'info' : 'warn') : badge('尚未拉取体检数据', 'mute'),
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'disabled': self.auditBusy ? 'disabled' : null,
						'click': refreshAudit
					}, self.auditBusy ? '体检中...' : '立即只读体检')
				])
			]),
			E('div', { 'class': 'mp-note' }, '只读检测光猫宿主机残留服务、端口暴露面与独立于 SAF 的第二套固件探针（/kmodule/msec_probe / 安全猫），不修改光猫闪存。'),

			aud.ok ? E('div', {}, [
				E('table', { 'class': 'mp-table', style: 'margin-bottom:10px;' }, [
					E('tbody', {}, [
						E('tr', {}, [
							E('th', { style: 'width:170px;' }, '安全猫探针 (msec_probe)'),
							E('td', {}, [
								msec.running
									? badge('运行中 (高危)', 'bad')
									: (msec.deployed ? badge('已部署但未运行', 'warn') : (msec.firmware_present ? badge('固件预置 / 未部署休眠', 'ok') : badge('未检出该组件', 'mute'))),
								msec.feedback_enable ? badge('feedback_enable=true', 'warn') : ''
							]),
							E('th', { style: 'width:160px;' }, '内核 safecat ipset'),
							E('td', { 'class': 'mp-mono' }, 'IPv4: ' + (msec.safecat_v4_count || 0) + ' 条 · IPv6: ' + (msec.safecat_v6_count || 0) + ' 条 · 拦截包: ' + (msec.safecat_drop_pkts || 0))
						]),
						E('tr', {}, [
							E('th', {}, '配置上报端点'),
							E('td', { 'class': 'mp-mono' }, (msec.endpoints && msec.endpoints.length) ? msec.endpoints.join(' | ') : '-'),
							E('th', {}, '纯内存应急处置'),
							E('td', {}, [
								E('button', {
									'class': 'cbi-button cbi-button-reset',
									style: 'padding:3px 10px;font-size:12px;',
									'disabled': self.auditBusy ? 'disabled' : null,
									'click': function () {
										self.auditBusy = true;
										self.rerenderTabBody();
										callApi('audit_msec_stop').then(function (r) {
											self.auditBusy = false;
											if (r) self.lastAudit = r;
											ui.addNotification(null, E('p', r && r.ok ? '已向光猫下发 killall msecprobe 并清空 safecat / safecatv6 集合。' : ('执行失败: ' + ((r && r.error) || ''))), (r && r.ok) ? 'info' : 'danger');
											self.rerenderTabBody();
										});
									}
								}, '紧急停用 msecprobe 并清空集合')
							])
						]),
						E('tr', {}, [
							E('th', {}, '软路由侧出网隔离 (nft)'),
							E('td', {}, [
								iso.active
									? badge('已启用 (丢弃 ' + (iso.drop_pkts || 0) + ' 包)', 'ok')
									: badge('未启用', 'mute'),
								E('button', {
									'class': 'cbi-button ' + (iso.active ? 'cbi-button-reset' : 'cbi-button-apply'),
									style: 'padding:3px 10px;font-size:12px;margin-left:6px;',
									'disabled': self.isoBusy ? 'disabled' : null,
									'click': function () {
										self.isoBusy = true;
										self.rerenderTabBody();
										callApi('audit_isolation', { enable: !iso.active }).then(function (r) {
											self.isoBusy = false;
											if (r && r.isolation) {
												self.lastAudit = self.lastAudit || {};
												self.lastAudit.isolation = r.isolation;
											}
											ui.addNotification(null, E('p', r && r.ok ? (!iso.active ? '已在软路由创建 inet modem_probe_guard，阻断光猫主动出网（保留内网管理互通）。' : '已关闭软路由出网隔离表。') : ('操作失败: ' + ((r && r.error) || ''))), (r && r.ok) ? 'info' : 'danger');
											self.rerenderTabBody();
										});
									}
								}, self.isoBusy ? '处理中...' : (iso.active ? '关闭出网隔离' : '一键隔离光猫出网'))
							]),
							E('th', {}, '探针域名拦截清单'),
							E('td', {}, [
								E('span', { 'class': 'mp-mono', style: 'font-size:11.5px;margin-right:8px;' }, (iso.probe_block_list || ['189cube.com', '189smarthome.com', 'securitycat.damddos.com', '101.89.180.237']).join(', ')),
								E('button', {
									'class': 'cbi-button',
									style: 'padding:2px 8px;font-size:11.5px;',
									'click': function () {
										var list = (iso.probe_block_list || []).filter(function (x) { return x.indexOf('.') >= 0 && !/^\d+(\.\d+){3}$/.test(x); });
										var txt = '! Telecom DPI & SafeCat probe C2 blocklist\n' + list.map(function (d) { return '||' + d + '^'; }).join('\n') + '\n';
										downloadText('modem_probe_adguard_block.txt', txt);
									}
								}, '下载 AdGuard 规则')
							])
						])
					])
				]),

				advice.length ? E('div', { 'class': 'mp-note', style: 'border-left:3px solid #d97706;' }, advice.map(function (a) {
					return E('div', {}, '• ' + a);
				})) : '',

				E('h5', { style: 'margin:10px 0 6px;' }, '宿主机监听端口与 WAN 防护暴露矩阵 (' + listeners.length + ')'),
				E('table', { 'class': 'mp-table', style: 'margin-bottom:10px;' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, '协议'), E('th', {}, '监听地址'), E('th', {}, '进程'), E('th', {}, 'WAN 拦截'), E('th', {}, '风险/说明')
					])),
					E('tbody', {}, listeners.length ? listeners.map(function (l) {
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, l.proto),
							E('td', { 'class': 'mp-mono' }, l.local_addr),
							E('td', { 'class': 'mp-mono' }, l.process),
							E('td', {}, l.wan_dropped ? badge('WAN已DROP', 'ok') : badge('无WAN规则', 'warn')),
							E('td', {}, [badge(l.severity.toUpperCase(), sevTone(l.severity)), E('span', { style: 'font-size:12px;' }, l.note)])
						]);
					}) : [E('tr', {}, E('td', { colspan: '5' }, '无非回环监听端口'))])
				]),

				E('h5', { style: 'margin:10px 0 6px;' }, '关键宿主机守护进程状态'),
				E('div', { 'class': 'mp-row', style: 'margin-bottom:10px;' }, daemons.map(function (d) {
					return badge(d.name + ': ' + (d.running ? '运行中' : '未运行'), d.name === 'msecprobe' ? (d.running ? 'bad' : 'ok') : (d.running ? 'info' : 'mute'));
				})),

				outbound.length ? E('div', { style: 'margin-bottom:8px;' }, [
					E('h5', { style: 'margin:6px 0;' }, '活跃外部 TCP 连接 (' + outbound.length + ')'),
					E('pre', { 'class': 'mp-pre' }, outbound.map(function (c) {
						return c.proto + ' ' + c.local_addr + ' -> ' + c.remote_addr + ' [' + c.state + '] ' + c.process;
					}).join('\n'))
				]) : '',

				natRules.length ? E('div', {}, [
					E('h5', { style: 'margin:6px 0;' }, 'iptables NAT 残留链规则 (FWK_APP_PRE / POST / dnsHiJack_nat)'),
					E('pre', { 'class': 'mp-pre', style: 'max-height:140px;' }, natRules.join('\n'))
				]) : ''
			]) : E('div', { 'class': 'mp-note', style: 'margin-bottom:0;' }, '点击右上角「立即只读体检」从光猫实时拉取宿主机安全审计信息。')
		]);

		// ---- Card 2: Live DPI Signature Exporter (OpenGFW / OAF / AdGuard / Domains) ----
		var runExport = function () {
			if (self.expBusy) return;
			self.expBusy = true;
			self.rerenderTabBody();
			var selCats = Object.keys(ec.categories || {}).filter(function (k) { return ec.categories[k]; });
			callApi('lab_rules_export', {
				format: ec.format,
				categories: selCats,
				start_id: parseInt(ec.start_id, 10) || 9001,
				opengfw_action: ec.opengfw_action,
				include_probe_block: !!ec.include_probe_block
			}).then(function (r) {
				self.expBusy = false;
				self.lastExport = r;
				if (!r || !r.ok) {
					ui.addNotification(null, E('p', '规则生成失败: ' + ((r && r.error) || '未知错误')), 'danger');
				}
				self.rerenderTabBody();
			}, function (err) {
				self.expBusy = false;
				ui.addNotification(null, E('p', '规则生成异常: ' + String(err)), 'danger');
				self.rerenderTabBody();
			});
		};

		var exportCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '光猫 DPI 特征库导出器（适配 OpenGFW / iStoreOS OAF / AdGuardHome）'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					badge('当前库: ' + (catMeta.source === 'modem_live' ? '本机光猫实时同步' : '内置参考样本') + ' · ' + (catMeta.total || 0) + ' 款 / ' + (catMeta.total_domains || 0) + ' 域名', catMeta.source === 'modem_live' ? 'ok' : 'info'),
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'disabled': self.appPickerBusy ? 'disabled' : null,
						'click': function () {
							self.appPickerBusy = true;
							self.rerenderTabBody();
							callApi('lab_app_catalog', 'refresh').then(function (r) {
								self.appPickerBusy = false;
								if (r && r.ok) self.fullAppCatalog = r;
								ui.addNotification(null, E('p', (r && r.refresh_msg) || '同步完成'), (r && r.refresh_ok) ? 'info' : 'warning');
								self.rerenderTabBody();
							});
						}
					}, self.appPickerBusy ? '读取解密中...' : '从光猫实时同步全量 m01_sig.bin')
				])
			]),
			E('div', { 'class': 'mp-note' }, '直接从当前接入的光猫拉取并解密 b01odmv3/m01_sig.bin，按软路由格式导出规则，方便桥接模式用户在软路由侧做统一分流与审计（不直接覆盖软路由现有配置）。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '导出格式'),
					E('select', {
						'change': function (ev) { ec.format = ev.target.value; self.rerenderTabBody(); }
					}, [
						E('option', { value: 'opengfw', selected: ec.format === 'opengfw' ? 'selected' : null }, 'OpenGFW 聚合规则 (/etc/opengfw/rules.yaml)'),
						E('option', { value: 'oaf', selected: ec.format === 'oaf' ? 'selected' : null }, 'iStoreOS OAF 扩展库 (/etc/appfilter/feature.cfg)'),
						E('option', { value: 'adguard', selected: ec.format === 'adguard' ? 'selected' : null }, 'AdGuardHome 规则 (||domain^)'),
						E('option', { value: 'domains', selected: ec.format === 'domains' ? 'selected' : null }, '纯域名清单 (每行一个)')
					])
				]),
				ec.format === 'opengfw' ? E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'OpenGFW 匹配动作'),
					E('select', {
						'change': function (ev) { ec.opengfw_action = ev.target.value; }
					}, [
						E('option', { value: 'allow', selected: ec.opengfw_action === 'allow' ? 'selected' : null }, 'allow + log (纯审计观测，推荐)'),
						E('option', { value: 'block', selected: ec.opengfw_action === 'block' ? 'selected' : null }, 'block + log (阻断测试)')
					])
				]) : (ec.format === 'oaf' ? E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'OAF 起始应用 ID'),
					E('input', {
						type: 'number', value: String(ec.start_id || 9001),
						'input': function (ev) { ec.start_id = parseInt(ev.target.value, 10) || 9001; }
					})
				]) : E('div', {})),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '额外安全规则'),
					E('label', { style: 'display:flex;align-items:center;gap:6px;font-weight:400;margin-top:4px;' }, [
						E('input', {
							type: 'checkbox',
							checked: ec.include_probe_block ? 'checked' : null,
							'change': function (ev) { ec.include_probe_block = !!ev.target.checked; }
						}),
						'附加屏蔽光猫探针 C2 域名（OpenGFW / AdGuard）'
					])
				])
			]),
			cats.length ? E('div', { 'class': 'mp-row', style: 'margin-bottom:10px;' }, [
				E('span', { style: 'font-size:12px;font-weight:700;margin-right:4px;' }, '按分类筛选（不选则导出全部分类）：')
			].concat(cats.map(function (c) {
				var on = !!(ec.categories && ec.categories[c.name]);
				return E('button', {
					'class': 'mp-cat-pill' + (on ? ' active' : ''),
					'click': function () {
						ec.categories[c.name] = !on;
						self.rerenderTabBody();
					}
				}, c.name + ' (' + c.count + ')');
			}))) : '',
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'disabled': self.expBusy ? 'disabled' : null,
					'click': runExport
				}, self.expBusy ? '生成中...' : '生成导出规则'),
				exp.ok && exp.content ? E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function () { downloadText(exp.filename || 'rules.txt', exp.content); }
				}, '下载 ' + (exp.filename || '规则文件')) : ''
			]),
			exp.notice ? E('div', { 'class': 'mp-note', style: 'margin-top:8px;' }, exp.notice) : '',
			exp.ok && exp.content ? E('div', { style: 'margin-top:8px;' }, [
				E('div', { style: 'font-size:12px;margin-bottom:4px;' }, '已生成 ' + (exp.rule_count || 0) + ' 条规则（覆盖 ' + (exp.app_count || 0) + ' 款应用 / ' + (exp.domain_count || 0) + ' 个独立域名），预览前 4000 字符：'),
				E('pre', { 'class': 'mp-pre', style: 'max-height:220px;' }, exp.content.slice(0, 4000))
			]) : ''
		]);

		// ---- Card 3: Read-Only Hardware Profile & MTD Flash Guard ----
		var hwCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '硬件档案与关键分区只读巡检 (/proc/capability & /proc/mtd)'),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function () {
						callApi('hw_profile').then(function (r) {
							if (r) self.lastHwProfile = r;
							self.rerenderTabBody();
						});
					}
				}, '读取硬件与分区档案')
			]),
			hw.ok ? E('div', {}, [
				E('table', { 'class': 'mp-table', style: 'margin-bottom:10px;' }, [
					E('tbody', {}, [
						E('tr', {}, [
							E('th', { style: 'width:150px;' }, '机型 / vid / SoC'),
							E('td', { 'class': 'mp-mono' }, (hw.board_type || '-') + ' / vid=' + (hw.vid || '-') + ' / ' + (hw.cpu_name || '-')),
							E('th', { style: 'width:150px;' }, 'I2C 光路设备'),
							E('td', { 'class': 'mp-mono' }, i2cDevs.length ? i2cDevs.join(', ') : '-')
						]),
						E('tr', {}, [
							E('th', {}, '2.5G 口 (eth0)'),
							E('td', { 'class': 'mp-mono', colspan: '3' }, hw.eth0_line || hw.ethernet_mac_raw || '-')
						])
					])
				]),
				(hw.warnings && hw.warnings.length) ? E('div', { 'class': 'mp-note', style: 'border-left:3px solid #dc2626;' }, hw.warnings.map(function (w) {
					return E('div', {}, '⚠ ' + w);
				})) : '',
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, 'MTD 设备'), E('th', {}, '分区名称'), E('th', {}, '大小'), E('th', {}, '十六进制长度'), E('th', {}, '擦除块')
					])),
					E('tbody', {}, mtdParts.map(function (p) {
						var isKey = p.name === 'parameter tags' || p.name === 'u-boot';
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, p.dev),
							E('td', { style: isKey ? 'font-weight:700;' : '' }, [p.name, p.name === 'parameter tags' ? badge('核心校准区', 'bad') : '']),
							E('td', { 'class': 'mp-mono' }, p.size_mib),
							E('td', { 'class': 'mp-mono' }, p.size_hex),
							E('td', { 'class': 'mp-mono' }, p.erase_hex)
						]);
					}))
				])
			]) : E('div', { 'class': 'mp-note', style: 'margin-bottom:0;' }, '点击右上角按钮只读读取 /proc/capability 与 /proc/mtd 分区表。')
		]);

		return E('div', {}, [auditCard, exportCard, hwCard]);
	},

	// ======================== TAB 6: DNS & BACKUP ========================
	renderTabDns: function () {
		var self = this;
		var st = this.lastStatus || {};
		var adm = this.lastAdmin || {};
		var live = st.ebt_live || [];
		var tracked = st.ebt_tracked || [];
		var snaps = adm.snapshots || [];
		var evRep = this.lastEbtVerify;
		var dc = this.lastDnsCheck;

		var dnsCheckCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '宽带 DNS 对比检测'),
			E('div', { 'class': 'mp-note' }, '探测时临时绕过本地 PassWall 直出 pppoe-wan，对比运营商与公共明文 UDP-53 及加密 DoH 解析结果。'),
			E('div', { 'class': 'mp-row' }, [
				E('input', { id: 'mp-dc-domain', type: 'text', value: (dc && dc.domain) ? dc.domain : 'example.com', placeholder: '输入检测域名', style: 'width:220px;' }),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						var domName = document.getElementById('mp-dc-domain').value || 'example.com';
						return callApi('dns_check', domName).then(function (r) {
							self.lastDnsCheck = r;
							self.rerenderTabBody();
						});
					})
				}, '开始检测')
			]),
			dc ? E('div', {}, [
				E('div', { style: 'margin:8px 0;' }, [badge(dc.verdict || '-', dc.verdict === 'NORMAL' ? 'ok' : 'bad'), E('span', {}, dc.note || '')]),
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '解析器'), E('th', {}, '协议'), E('th', {}, '返回 IP'), E('th', {}, 'TTL'), E('th', {}, '耗时'), E('th', {}, '状态')])),
					E('tbody', {}, (dc.results || []).map(function (r) {
						return E('tr', {}, [
							E('td', {}, r.resolver),
							E('td', {}, badge(r.proto, r.proto === 'UDP-53' ? 'warn' : 'info')),
							E('td', { 'class': 'mp-mono' }, (r.ips && r.ips.length) ? r.ips.join(', ') : '-'),
							E('td', { 'class': 'mp-mono' }, String(r.ttl || '-')),
							E('td', { 'class': 'mp-mono' }, r.rtt_ms + ' ms'),
							E('td', {}, r.error ? badge(r.error, 'bad') : badge('OK', 'ok'))
						]);
					}))
				])
			]) : ''
		]);

		var ebtCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '光猫 ebtables DNS 规则测试'),
			E('div', { 'class': 'mp-note' }, '单域名规则默认 10 分钟自动过期。实测光猫内核 dns_pkt_parse 仅匹配纯 IPv4/IPv6 (0x0800/0x86dd) 且无 EDNS0 (arcount=0) 的查询，不解包 0x8864 PPPoE。'),
			E('div', { 'class': 'mp-row' }, [
				E('input', { id: 'mp-ebt-domain', type: 'text', value: 'example.com', placeholder: '单条测试域名', style: 'width:180px;' }),
				E('select', { id: 'mp-ebt-chain' }, [
					E('option', { value: 'NAT_PREROUTING' }, 'nat:PREROUTING'),
					E('option', { value: 'INPUT' }, 'filter:INPUT'),
					E('option', { value: 'FORWARD' }, 'filter:FORWARD'),
					E('option', { value: 'PREROUTING' }, 'filter:PREROUTING')
				]),
				E('select', { id: 'mp-ebt-proto' }, [
					E('option', { value: 'any' }, '全部帧'),
					E('option', { value: 'ipv4' }, '0x0800 (IPv4)'),
					E('option', { value: 'pppoe' }, '0x8864 (PPPoE)')
				]),
				E('select', { id: 'mp-ebt-action' }, [
					E('option', { value: 'reply-a' }, '返回指定 IP'),
					E('option', { value: 'drop' }, '直接丢弃')
				]),
				E('input', { id: 'mp-ebt-ip', type: 'text', value: (window.location && window.location.hostname) || '192.168.1.1', style: 'width:125px;' }),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('ebt_apply', {
							domain: document.getElementById('mp-ebt-domain').value,
							chain: document.getElementById('mp-ebt-chain').value,
							proto: document.getElementById('mp-ebt-proto').value,
							action: document.getElementById('mp-ebt-action').value,
							reply_ip: document.getElementById('mp-ebt-ip').value,
							ttl_minutes: 10
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? ('已下发规则: ' + r.rule.domain) : ('失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshStatusOnly(true);
						});
					})
				}, '下发规则'),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						var domName = document.getElementById('mp-ebt-domain').value || 'example.com';
						return callApi('ebt_verify', domName).then(function (r) {
							self.lastEbtVerify = r;
							return self.refreshStatusOnly(true);
						});
					})
				}, '双通路验证'),
				(live.length > 0 || tracked.length > 0) ? E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': ui.createHandlerFn(this, function () {
						return callApi('ebt_clear').then(function () {
							self.lastEbtVerify = null;
							return self.refreshStatusOnly(true);
						});
					})
				}, '清空规则') : ''
			]),
			evRep ? E('div', { style: 'margin:8px 0;padding:8px 10px;border-radius:6px;background:rgba(37,99,235,.07);border:1px solid rgba(37,99,235,.25);' }, [
				E('div', { style: 'margin-bottom:6px;' }, [badge(evRep.verdict || '-', evRep.verdict === 'MODEM_EBT_HIJACK_OK' ? 'ok' : 'warn'), E('span', { style: 'font-size:12px;' }, evRep.note || '')]),
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '通路'), E('th', {}, '帧类型'), E('th', {}, '返回 IP'), E('th', {}, 'TTL'), E('th', {}, '耗时'), E('th', {}, '状态')])),
					E('tbody', {}, (evRep.results || []).map(function (r) {
						return E('tr', {}, [
							E('td', {}, r.resolver),
							E('td', {}, badge(r.proto, r.proto.indexOf('0x0800') >= 0 ? 'info' : 'warn')),
							E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, (r.ips && r.ips.length) ? r.ips.join(', ') : '-'),
							E('td', { 'class': 'mp-mono' }, String(r.ttl || '-')),
							E('td', { 'class': 'mp-mono' }, r.rtt_ms + ' ms'),
							E('td', {}, r.error ? badge(r.error, 'bad') : badge('OK', 'ok'))
						]);
					}))
				])
			]) : '',
			live.length === 0
				? E('div', { style: 'opacity:.65;font-size:12px;' }, '当前无活跃测试规则')
				: E('table', { 'class': 'mp-table', style: 'margin-top:6px;' }, [
					E('thead', {}, E('tr', {}, [E('th', {}, '链'), E('th', {}, '规则详情'), E('th', {}, '命中包数'), E('th', {}, '字节数')])),
					E('tbody', {}, live.map(function (l) {
						return E('tr', {}, [
							E('td', {}, badge(l.chain, 'info')),
							E('td', { 'class': 'mp-mono' }, l.line),
							E('td', { 'class': 'mp-mono', style: 'font-weight:700;color:' + (l.pkts > 0 ? '#16a34a' : 'inherit') }, String(l.pkts)),
							E('td', { 'class': 'mp-mono' }, fmtBytes(l.bytes))
						]);
					}))
				]),
			tracked.length > 0 ? E('div', { style: 'font-size:11.5px;opacity:.7;margin-top:6px;' }, '自动清理倒计时: ' + tracked.map(function (r) { return r.domain + ' (' + r.expires_in_sec + 's)'; }).join(' | ')) : ''
		]);

		var snapCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '光猫配置备份与回滚'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('admin_snap_create', '手动快照').then(function (r) {
							ui.addNotification(null, E('p', r.ok ? ('已创建备份快照: ' + r.snapshot.id) : ('创建失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshAdmin();
						});
					})
				}, '立即备份当前配置')
			]),
			E('div', { 'class': 'mp-note' }, '快照保存在软路由内存目录（重启软路由后清空），重要配置建议点击「下载」保存到本地电脑。'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '快照 ID'), E('th', {}, '时间'), E('th', {}, '备注'), E('th', {}, '大小'), E('th', {}, '操作')])),
				E('tbody', {}, snaps.length === 0
					? [E('tr', {}, [E('td', { colspan: 5, style: 'text-align:center;opacity:.65;' }, '暂无配置快照')])]
					: snaps.map(function (s) {
						return E('tr', {}, [
							E('td', { 'class': 'mp-mono' }, s.id),
							E('td', { 'class': 'mp-mono' }, fmtDateTime(s.created_at)),
							E('td', {}, s.reason || '-'),
							E('td', { 'class': 'mp-mono' }, fmtBytes(s.size_bytes)),
							E('td', { style: 'white-space:nowrap;' }, [
								E('button', {
									'class': 'cbi-button cbi-button-action',
									style: 'margin-right:6px;padding:2px 8px;font-size:12px;',
									'click': ui.createHandlerFn(self, function () {
										return callApi('admin_snap_get', s.id).then(function (r) {
											if (r && r.ok && r.content) downloadText(s.id + '.json', r.content);
										});
									})
								}, '下载'),
								E('button', {
									'class': 'cbi-button cbi-button-reset',
									style: 'padding:2px 8px;font-size:12px;',
									'click': ui.createHandlerFn(self, function () {
										if (!window.confirm('确认回滚光猫核心配置至快照 ' + s.id + ' 并保存到闪存？回滚后需重启光猫生效。')) return;
										return callApi('admin_snap_restore', { id: s.id, save_flash: true }).then(function (r) {
											ui.addNotification(null, E('p', r.ok ? ('已还原 ' + r.cmds_run + ' 项配置并保存闪存，重启光猫生效。') : ('回滚失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
											return self.refreshAdmin();
										});
									})
								}, '回滚')
							])
						]);
					}))
			])
		]);

		var m = st.metrics || {};
		var sb = st.sandbox || {};
		var sbLogs = sb.logs || [];
		var landMeta = sb.landing || { has_image: false, style: 'image_only' };
		var dcRep = this.lastDnsCheatVerify;
		var dcOn = m.dnscheat_enable === 1;
		var devs = this.lanDevices || [];
		var sbCfg = this.sbCfg;
		var mxCfg = this.mxCfg;

		if (!sbCfg.target_ip && devs.length > 0) {
			var pad = devs.find(function (d) { return (d.name || '').toLowerCase().indexOf('pad') >= 0; });
			sbCfg.target_ip = pad ? pad.ip : devs[0].ip;
		}

		// ---- Card 1: Single LAN Device Real Hijack Sandbox (Max 60s) ----
		var devOptions = devs.map(function (d) {
			var label = (d.online ? '[在线] ' : '[离线] ') + (d.name ? (d.name + ' · ') : '') + d.ip + (d.iface ? (' (' + d.iface + ')') : '');
			return E('option', { value: d.ip, selected: sbCfg.target_ip === d.ip ? 'selected' : null }, label);
		});
		devOptions.push(E('option', { value: '__custom__', selected: sbCfg.target_ip === '__custom__' ? 'selected' : null }, '手动输入内网 IP...'));

		var sandboxCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '单设备实机劫持体验（最长 30 分钟自动停止）'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					sb.active
						? badge('运行中 · ' + (sb.target_name || sb.target_ip) + ' · 剩余 ' + fmtDur(sb.expires_in_sec || 0), 'bad')
						: badge('未开启', 'mute'),
					dcOn
						? badge('光猫 dnscheat=1', 'bad')
						: badge('光猫 dnscheat=0', 'ok')
				])
			]),
			E('div', { 'class': 'mp-note' }, '仅将选定单台设备（如平板/手机）的 DNS 临时直出 pppoe-wan 发往公网明文 UDP-53，由光猫内核 dnscheat 真劫持返回 192.168.1.1，家里其他设备零影响。注意：仅明文 HTTP 网址（如 http://neverssl.com、http://example.com）会直接弹出海报/网关页；HTTPS 加密网站（如百度/B站等 443 端口）因 TLS 证书校验机制必然显示网络错误，属于正常现象。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '目标内网设备（仅对此设备生效）'),
					E('div', { style: 'display:flex;gap:6px;align-items:center;min-width:0;' }, [
						E('select', {
							id: 'sb-dev-sel', style: 'flex:1 1 0;min-width:0;width:0;',
							'change': function (ev) { sbCfg.target_ip = ev.target.value; self.rerenderTabBody(); }
						}, devOptions),
						E('button', {
							'class': 'cbi-button', style: 'padding:4px 10px;font-size:12px;flex-shrink:0;',
							'click': ui.createHandlerFn(this, function () {
								return callApi('sandbox_devices').then(function (r) {
									if (r && r.ok && Array.isArray(r.devices)) self.lanDevices = r.devices;
									self.rerenderTabBody();
								});
							})
						}, '刷新')
					])
				]),
				sbCfg.target_ip === '__custom__' ? E('div', { 'class': 'mp-field' }, [
					E('label', {}, '手动输入设备内网 IP'),
					E('input', {
						type: 'text', value: sbCfg.custom_ip, placeholder: '例如 192.168.1.100',
						'input': function (ev) { sbCfg.custom_ip = ev.target.value; }
					})
				]) : '',
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '持续时长（10–1800 秒 / 最长 30 分钟，到点自动恢复）'),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;align-items:center;' }, [
						E('input', {
							type: 'number', min: '10', max: '1800', value: String(sbCfg.duration_sec), style: 'width:76px;flex:0 0 76px;',
							'change': function (ev) {
								var n = parseInt(ev.target.value, 10) || 180;
								if (n < 10) n = 10;
								if (n > 1800) n = 1800;
								sbCfg.duration_sec = n;
								ev.target.value = String(n);
							}
						})
					].concat([[60, '1分钟'], [180, '3分钟'], [300, '5分钟'], [600, '10分钟'], [1800, '30分钟']].map(function (pair) {
						var sec = pair[0];
						return E('button', {
							'class': 'cbi-button' + (sbCfg.duration_sec === sec ? ' cbi-button-action' : ''),
							style: 'padding:3px 8px;font-size:12px;',
							'click': function () { sbCfg.duration_sec = sec; self.rerenderTabBody(); }
						}, pair[1]);
					})))
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '劫持复现模式'),
					E('select', {
						'change': function (ev) { sbCfg.mode = ev.target.value; self.rerenderTabBody(); }
					}, [
						E('option', { value: 'all', selected: sbCfg.mode === 'all' ? 'selected' : null }, '全明文直出（推荐平板复现）'),
						E('option', { value: 'split', selected: sbCfg.mode === 'split' ? 'selected' : null }, '国内明文劫持 + 海外继续走代理'),
						E('option', { value: 'single', selected: sbCfg.mode === 'single' ? 'selected' : null }, '仅指定测试域名触发劫持')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '直出上游明文 DNS (PPPoE UDP-53)'),
					E('select', {
						'change': function (ev) { sbCfg.upstream_dns = ev.target.value; self.rerenderTabBody(); }
					}, [
						E('option', { value: '223.5.5.5', selected: sbCfg.upstream_dns === '223.5.5.5' ? 'selected' : null }, '阿里 DNS (223.5.5.5)'),
						E('option', { value: '114.114.114.114', selected: sbCfg.upstream_dns === '114.114.114.114' ? 'selected' : null }, '114 DNS (114.114.114.114)'),
						E('option', { value: '119.29.29.29', selected: sbCfg.upstream_dns === '119.29.29.29' ? 'selected' : null }, '腾讯 DNSPod (119.29.29.29)'),
						E('option', { value: '180.76.76.76', selected: sbCfg.upstream_dns === '180.76.76.76' ? 'selected' : null }, '百度 DNS (180.76.76.76)'),
						E('option', { value: '8.8.8.8', selected: sbCfg.upstream_dns === '8.8.8.8' ? 'selected' : null }, 'Google DNS (8.8.8.8)'),
						E('option', { value: '1.1.1.1', selected: sbCfg.upstream_dns === '1.1.1.1' ? 'selected' : null }, 'Cloudflare (1.1.1.1)'),
						E('option', { value: 'isp', selected: sbCfg.upstream_dns === 'isp' ? 'selected' : null }, '运营商宽带 DNS (自动)'),
						E('option', { value: '__custom__', selected: sbCfg.upstream_dns === '__custom__' ? 'selected' : null }, '自定义 DNS IP...')
					])
				]),
				sbCfg.upstream_dns === '__custom__' ? E('div', { 'class': 'mp-field' }, [
					E('label', {}, '自定义上游 DNS IP'),
					E('input', {
						type: 'text', value: sbCfg.custom_up, placeholder: '例如 9.9.9.9 或 1.2.3.4',
						'input': function (ev) { sbCfg.custom_up = ev.target.value; }
					})
				]) : '',
				sbCfg.mode === 'single' ? E('div', { 'class': 'mp-field' }, [
					E('label', {}, '单域名匹配（含子域名）'),
					E('input', {
						type: 'text', value: sbCfg.test_domain, placeholder: '例如 neverssl.com',
						'input': function (ev) { sbCfg.test_domain = ev.target.value; }
					})
				]) : ''
			]),
			E('div', { 'class': 'mp-toggles' }, [
				(function () {
					var c1 = E('input', { type: 'checkbox', 'change': function (ev) { sbCfg.enable_dnscheat = ev.target.checked; } });
					c1.checked = !!sbCfg.enable_dnscheat;
					var c2 = E('input', { type: 'checkbox', 'change': function (ev) { sbCfg.block_dot_853 = ev.target.checked; } });
					c2.checked = !!sbCfg.block_dot_853;
					var c3 = E('input', { type: 'checkbox', 'change': function (ev) { sbCfg.rewrite_ttl_5s = ev.target.checked; } });
					c3.checked = !!sbCfg.rewrite_ttl_5s;
					var c4 = E('input', { type: 'checkbox', 'change': function (ev) { sbCfg.custom_landing = ev.target.checked; } });
					c4.checked = !!sbCfg.custom_landing;
					var c5 = E('input', { type: 'checkbox', 'change': function (ev) { sbCfg.bypass_captive_probe = ev.target.checked; } });
					c5.checked = !!sbCfg.bypass_captive_probe;
					return E('div', { style: 'display:flex;flex-wrap:wrap;gap:12px 16px;' }, [
						E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [c1, '同步开启光猫 dnscheat']),
						E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [c4, '命中后展示「反诈合规提醒海报页」（否则直达光猫原页）']),
						E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [c5, '放行系统联网心跳（仅在需保持 Wi-Fi 在线手动测 HTTP 网页时勾选）']),
						E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [c2, '临时拦截该设备 DoT(853) 防绕过']),
						E('label', { style: 'display:inline-flex;align-items:center;gap:4px;' }, [c3, '防缓存污染（回包 TTL 改 5 秒，取消则保留原生 3600 秒）'])
					]);
				})()
			]),
			E('div', { 'class': 'mp-toggles', style: 'border-style:solid;background:rgba(148,163,184,.04);' }, [
				E('strong', { style: 'font-size:12px;' }, '自定义展示图片（仅存软路由，零写入光猫）：'),
				(function () {
					var fileInput = E('input', {
						type: 'file',
						accept: 'image/png,image/jpeg,image/webp,image/gif',
						style: 'display:none;',
						'change': function (ev) {
							var f = ev.target.files && ev.target.files[0];
							if (!f) return;
							if (f.size > 5 * 1024 * 1024) {
								ui.addNotification(null, E('p', '图片超过 5 MB 上限，请压缩后再上传。'), 'danger');
								ev.target.value = '';
								return;
							}
							var uploadUrl = 'http://' + window.location.hostname + ':19080/__mp_landing_upload';
							fetch(uploadUrl, {
								method: 'POST',
								headers: {
									'X-Filename': encodeURIComponent(f.name),
									'X-Style': landMeta.style || 'image_only'
								},
								body: f
							}).then(function (resp) { return resp.json(); }).then(function (r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', '自定义图片已上传至软路由：' + r.landing.filename + ' (' + fmtBytes(r.landing.size_bytes) + ')'), 'info');
									return self.refreshStatusOnly(false);
								} else {
									ui.addNotification(null, E('p', '上传失败: ' + ((r && r.error) || '未知错误')), 'danger');
								}
							}).catch(function (err) {
								ui.addNotification(null, E('p', '上传请求失败: ' + String(err)), 'danger');
							});
						}
					});
					return E('span', { style: 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
						fileInput,
						E('button', {
							'class': 'cbi-button cbi-button-action',
							style: 'padding:3px 10px;font-size:12px;',
							'click': function () { fileInput.click(); }
						}, landMeta.has_image ? '更换图片' : '上传图片 (JPG/PNG/WebP/GIF)'),
						E('select', {
							style: 'min-height:28px;font-size:12px;',
							'change': ui.createHandlerFn(self, function (ev) {
								return callApi('sandbox_landing_style', { style: ev.target.value }).then(function (r) {
									ui.addNotification(null, E('p', r.ok ? '落地页展示样式已切换。' : ('切换失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
									return self.refreshStatusOnly(false);
								});
							})
						}, [
							E('option', { value: 'image_only', selected: landMeta.style !== 'card' ? 'selected' : null }, '纯图片全屏展示'),
							E('option', { value: 'card', selected: landMeta.style === 'card' ? 'selected' : null }, '图文提醒页（替换海报）')
						]),
						landMeta.has_image ? E('button', {
							'class': 'cbi-button cbi-button-reset',
							style: 'padding:3px 10px;font-size:12px;',
							'click': ui.createHandlerFn(self, function () {
								return callApi('sandbox_landing_reset').then(function () {
									ui.addNotification(null, E('p', '已删除自定义图片，恢复默认反诈合规海报。'), 'info');
									return self.refreshStatusOnly(false);
								});
							})
						}, '恢复默认海报') : '',
						landMeta.has_image ? E('span', { style: 'display:inline-flex;align-items:center;gap:6px;font-size:12px;' }, [
							E('img', {
								src: 'http://' + window.location.hostname + ':19080/__mp_custom_img?v=' + (landMeta.updated_at || 0),
								style: 'height:32px;width:auto;border-radius:4px;border:1px solid rgba(100,116,139,.4);'
							}),
							E('span', { 'class': 'mp-mono' }, (landMeta.filename || '已上传') + ' (' + fmtBytes(landMeta.size_bytes || 0) + ')')
						]) : E('span', { style: 'font-size:12px;opacity:.7;' }, '当前使用默认反诈合规海报')
					]);
				})()
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button ' + (sb.active ? 'cbi-button-reset' : 'cbi-button-apply'),
					'disabled': self.sbBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						if (self.sbBusy) return;
						if (sb.active) {
							self.sbBusy = true;
							self.rerenderTabBody();
							return callApi('sandbox_stop').then(function () {
								ui.addNotification(null, E('p', '已立即停止单设备沙箱、清理全部临时规则并将光猫 dnscheat 归零。'), 'info');
								return self.refreshStatusOnly(true);
							}).then(function () {
								self.sbBusy = false;
								self.rerenderTabBody();
							}, function () {
								self.sbBusy = false;
								self.rerenderTabBody();
							});
						}
						var ip = sbCfg.target_ip === '__custom__' ? sbCfg.custom_ip.trim() : sbCfg.target_ip;
						var up = sbCfg.upstream_dns === '__custom__' ? sbCfg.custom_up.trim() : sbCfg.upstream_dns;
						if (!ip) {
							ui.addNotification(null, E('p', '请先选择或填写一台内网设备 IP。'), 'warning');
							return;
						}
						var dur = Math.min(1800, Math.max(10, parseInt(sbCfg.duration_sec, 10) || 180));
						var devObj = devs.find(function (d) { return d.ip === ip; }) || {};
						self.sbBusy = true;
						self.rerenderTabBody();
						return callApi('sandbox_start', {
							target_ip: ip,
							target_mac: devObj.mac || '',
							target_name: devObj.name || '',
							duration_sec: dur,
							mode: sbCfg.mode,
							upstream_dns: up || '223.5.5.5',
							test_domain: sbCfg.test_domain || 'neverssl.com',
							enable_dnscheat: !!sbCfg.enable_dnscheat,
							rewrite_ttl_5s: !!sbCfg.rewrite_ttl_5s,
							block_dot_853: !!sbCfg.block_dot_853,
							custom_landing: !!sbCfg.custom_landing,
							bypass_captive_probe: !!sbCfg.bypass_captive_probe
						}).then(function (r) {
							ui.addNotification(null, E('p', r.ok
								? ('已对 ' + (devObj.name || ip) + ' 开启单机劫持体验（' + fmtDur(dur) + '后自动恢复），现在可在平板浏览器打开 http://neverssl.com 或随机测试网址验证。')
								: ('启动失败: ' + (r.error || ''))), r.ok ? 'warning' : 'danger');
							return self.refreshStatusOnly(true);
						}).then(function () {
							self.sbBusy = false;
							self.rerenderTabBody();
						}, function () {
							self.sbBusy = false;
							self.rerenderTabBody();
						});
					})
				}, self.sbBusy ? (sb.active ? '正在停止...' : '正在开启...') : (sb.active ? '停止并全部恢复' : '开启单设备实机劫持')),
				E('a', {
					'class': 'cbi-button',
					'href': 'http://' + window.location.hostname + ':19080/',
					'target': '_blank',
					'style': 'text-decoration:none;display:inline-flex;align-items:center;'
				}, '预览反诈提醒页'),
				sb.active ? E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						var next = !dcOn;
						return callApi('dnscheat_set', { enable: next, ttl_seconds: Math.max(10, sb.expires_in_sec || 30) }).then(function (r) {
							ui.addNotification(null, E('p', next ? '已开启光猫 dnscheat=1（平板刷新即跳光猫）' : '已临时关闭光猫 dnscheat=0（沙箱仍保持直出，平板刷新应恢复正常网页）'), 'info');
							return self.refreshStatusOnly(true);
						});
					})
				}, dcOn ? '仅关光猫 dnscheat (实时对比)' : '重新开启光猫 dnscheat') : ''
			]),
			E('div', { 'class': 'mp-row', style: 'font-size:12px;padding:7px 10px;border-radius:6px;background:rgba(148,163,184,.08);' }, [
				E('strong', {}, '平板浏览器推荐测试网址（纯 HTTP，无缓存干扰）：'),
				E('code', { 'class': 'mp-mono', style: 'padding:2px 6px;background:rgba(0,0,0,.08);border-radius:4px;' }, 'http://' + sbCfg.rand_host),
				E('code', { 'class': 'mp-mono', style: 'padding:2px 6px;background:rgba(0,0,0,.08);border-radius:4px;' }, 'http://neverssl.com'),
				E('code', { 'class': 'mp-mono', style: 'padding:2px 6px;background:rgba(0,0,0,.08);border-radius:4px;' }, 'http://example.com'),
				E('button', {
					'class': 'cbi-button', style: 'padding:1px 8px;font-size:11.5px;',
					'click': function () {
						sbCfg.rand_host = 'test-' + Math.floor(1000 + Math.random() * 9000) + '.neverssl.com';
						self.rerenderTabBody();
					}
				}, '换随机网址')
			]),
			(sb.active || sbLogs.length > 0) ? E('div', { style: 'margin-top:8px;' }, [
				E('div', { 'class': 'mp-row', style: 'margin-bottom:6px;font-size:12px;' }, [
					badge('nft 拦截包数: ' + (sb.nft_hit_packets || 0), 'info'),
					badge('累计查询: ' + (sb.total_queries || 0), 'mute'),
					badge('光猫劫持命中: ' + (sb.hijacked_queries || 0), (sb.hijacked_queries || 0) > 0 ? 'bad' : 'ok'),
					badge('提醒页弹出: ' + (sb.landing_hits || 0) + ' 次', (sb.landing_hits || 0) > 0 ? 'warn' : 'mute'),
					sb.active ? E('span', { style: 'opacity:.8;' }, '当前目标: ' + (sb.target_name || sb.target_ip) + ' (' + sb.target_ip + ') → 上游 ' + sb.upstream_dns + ':53') : ''
				]),
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, '时间'),
						E('th', {}, '查询域名 / 类型'),
						E('th', {}, '转发路径 / 上游'),
						E('th', {}, '光猫返回 IP'),
						E('th', {}, '原始TTL / 下发TTL'),
						E('th', {}, '耗时'),
						E('th', {}, '判定')
					])),
					E('tbody', {}, sbLogs.length === 0
						? [E('tr', {}, [E('td', { colspan: 7, style: 'text-align:center;opacity:.65;padding:12px;' }, '等待平板发出 DNS 查询（请在平板浏览器打开 http://neverssl.com 或刷新网页）...')])]
						: sbLogs.slice(0, 25).map(function (l) {
							return E('tr', { 'class': l.hijacked ? 'mp-risk-row' : '' }, [
								E('td', { 'class': 'mp-mono' }, fmtTime(l.ts)),
								E('td', { 'class': 'mp-mono', style: 'font-weight:600;' }, l.domain + ' (' + l.qtype + ')'),
								E('td', { 'class': 'mp-mono', style: 'font-size:11.5px;' }, l.route + ' · ' + l.upstream),
								E('td', { 'class': 'mp-mono', style: 'font-weight:700;' }, (l.ips && l.ips.length) ? l.ips.join(', ') : (l.error || '-')),
								E('td', { 'class': 'mp-mono' }, (l.original_ttl || '-') + 's / ' + (l.sent_ttl || '-') + 's'),
								E('td', { 'class': 'mp-mono' }, l.rtt_ms + ' ms'),
								E('td', {}, l.error ? badge('失败', 'warn') : (l.hijacked ? badge('已劫持至光猫', 'bad') : badge('正常解析', 'ok')))
							]);
						}))
				])
			]) : ''
		]);

		// ---- Card 2: Multi-DNS Full Matrix Bridge Hijack Comparison (dnscheat) ----
		var plainChoices = [
			['isp', '运营商宽带DNS'],
			['223.5.5.5', '阿里 223.5.5.5'],
			['223.6.6.6', '阿里 223.6.6.6'],
			['119.29.29.29', '腾讯 119.29.29.29'],
			['114.114.114.114', '114 DNS'],
			['180.76.76.76', '百度 180.76.76.76'],
			['8.8.8.8', 'Google 8.8.8.8'],
			['1.1.1.1', 'Cloudflare 1.1.1.1']
		];
		var encChoices = [
			['alidns_doh', 'AliDNS DoH'],
			['dnspod_doh', 'DNSPod DoH'],
			['cf_doh', 'Cloudflare DoH'],
			['ali_dot', '阿里 DoT(853)'],
			['dnspod_dot', '腾讯 DoT(853)']
		];
		var toggleArr = function (arr, val, on) {
			var idx = arr.indexOf(val);
			if (on && idx < 0) arr.push(val);
			if (!on && idx >= 0) arr.splice(idx, 1);
		};

		var dnscheatCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '多 DNS 全矩阵桥接劫持对比测试 (dnscheat)'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					dcOn ? badge('内核 g_DnsCheatEnable = 1' + (m.dnscheat_expires_in_sec > 0 ? (' · 剩余 ' + fmtDur(m.dnscheat_expires_in_sec)) : ''), 'bad')
						: badge('内核 g_DnsCheatEnable = 0 (安全关闭)', 'ok'),
					badge('urlRedir=' + (m.url_redir_enable || 0), m.url_redir_enable === 1 ? 'bad' : 'mute')
				])
			]),
			E('div', { 'class': 'mp-note' }, '并发对勾选的全部明文 UDP-53（直出桥接 pppoe-wan）与加密 DoH/DoT 进行「关闭前 → 开启后」同表左右对照，仅开闸约 1.5 秒并强制归零。可自由输入任意自定义公网 IP（甚至黑洞 IP 如 1.2.3.4）验证光猫 1ms 原地伪造。'),
			E('div', { 'class': 'mp-row' }, [
				E('input', {
					type: 'text', value: mxCfg.domain, placeholder: '测试域名', style: 'width:180px;',
					'input': function (ev) { mxCfg.domain = ev.target.value; }
				})
			].concat(
				['example.com', 'neverssl.com', 'www.baidu.com', 'www.qq.com'].map(function (d) {
					return E('button', {
						'class': 'cbi-button' + (mxCfg.domain === d ? ' cbi-button-action' : ''),
						style: 'padding:3px 8px;font-size:12px;',
						'click': function () { mxCfg.domain = d; self.rerenderTabBody(); }
					}, d);
				}),
				[E('input', {
					type: 'text', value: mxCfg.custom_dns, placeholder: '追加自定义 DNS IP（逗号分隔，如 9.9.9.9, 1.2.3.4）', style: 'width:290px;max-width:100%;',
					'input': function (ev) { mxCfg.custom_dns = ev.target.value; }
				})]
			)),
			E('div', { 'class': 'mp-toggles', style: 'margin-bottom:8px;' }, [
				E('strong', { style: 'font-size:12px;' }, '明文 UDP-53：')
			].concat(plainChoices.map(function (item) {
				var chk = E('input', {
					type: 'checkbox',
					'change': function (ev) { toggleArr(mxCfg.plains, item[0], ev.target.checked); }
				});
				chk.checked = mxCfg.plains.indexOf(item[0]) >= 0;
				return E('label', { style: 'display:inline-flex;align-items:center;gap:4px;font-size:12px;' }, [chk, item[1]]);
			}))),
			E('div', { 'class': 'mp-toggles', style: 'margin-bottom:10px;' }, [
				E('strong', { style: 'font-size:12px;' }, '加密对照 (DoH/DoT)：')
			].concat(encChoices.map(function (item) {
				var chk = E('input', {
					type: 'checkbox',
					'change': function (ev) { toggleArr(mxCfg.encs, item[0], ev.target.checked); }
				});
				chk.checked = mxCfg.encs.indexOf(item[0]) >= 0;
				return E('label', { style: 'display:inline-flex;align-items:center;gap:4px;font-size:12px;' }, [chk, item[1]]);
			}))),
			E('div', { 'class': 'mp-row' }, [
				dcOn ? E('button', {
					'class': 'cbi-button cbi-button-reset',
					'click': ui.createHandlerFn(this, function () {
						return callApi('dnscheat_set', { enable: false, ttl_seconds: 0 }).then(function (r) {
							ui.addNotification(null, E('p', r.ok ? '已强制归零 g_DnsCheatEnable=0。' : ('关闭失败: ' + (r.error || ''))), r.ok ? 'info' : 'danger');
							return self.refreshStatusOnly(true);
						});
					})
				}, '关闭 dnscheat (归零)') : E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, function () {
						return callApi('dnscheat_verify', {
							domain: mxCfg.domain || 'example.com',
							plain_servers: mxCfg.plains,
							custom_dns: mxCfg.custom_dns || '',
							encrypted_ids: mxCfg.encs
						}).then(function (r) {
							self.lastDnsCheatVerify = r;
							ui.addNotification(null, E('p', r.verdict === 'BRIDGE_PPPOE_HIJACK_CONFIRMED'
								? ('全矩阵实测完成：明文 UDP-53 命中劫持 ' + r.plain_hijacked + '/' + r.plain_tested + ' 路，加密 DoH/DoT 豁免 ' + r.enc_immune + '/' + r.enc_tested + ' 路，已自动归零。')
								: ('实测完成：' + (r.note || r.error || ''))), r.verdict === 'BRIDGE_PPPOE_HIJACK_CONFIRMED' ? 'warning' : 'info');
							return self.refreshStatusOnly(true);
						});
					})
				}, '一键全矩阵对照实测 (约1.5秒自动归零)')
			]),
			(dcRep && dcRep.matrix && dcRep.matrix.length > 0) ? E('div', { style: 'margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(220,38,38,.05);border:1px solid rgba(220,38,38,.25);' }, [
				E('div', { style: 'margin-bottom:6px;line-height:1.5;' }, [
					badge(dcRep.verdict || '-', dcRep.verdict === 'BRIDGE_PPPOE_HIJACK_CONFIRMED' ? 'bad' : 'warn'),
					badge('内核读数: 前=' + dcRep.flag_before + ' / 测=' + dcRep.flag_during + ' / 后=' + dcRep.flag_after, dcRep.flag_after === 0 ? 'ok' : 'bad'),
					badge('明文劫持 ' + dcRep.plain_hijacked + '/' + dcRep.plain_tested, dcRep.plain_hijacked > 0 ? 'bad' : 'ok'),
					badge('加密免疫 ' + dcRep.enc_immune + '/' + dcRep.enc_tested, 'info'),
					E('div', { style: 'font-size:12px;margin-top:4px;' }, dcRep.note || '')
				]),
				E('table', { 'class': 'mp-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, 'DNS 解析器'),
						E('th', {}, '协议 / 封装'),
						E('th', {}, '关闭前 (g_DnsCheatEnable=0)'),
						E('th', {}, '开启后 (g_DnsCheatEnable=1)'),
						E('th', {}, '判定')
					])),
					E('tbody', {}, dcRep.matrix.map(function (row) {
						var bTxt = (row.before_ips && row.before_ips.length)
							? (row.before_ips.join(', ') + ' (TTL=' + row.before_ttl + ', ' + row.before_rtt_ms + 'ms)')
							: (row.before_err || '-');
						var aTxt = (row.after_ips && row.after_ips.length)
							? (row.after_ips.join(', ') + ' (TTL=' + row.after_ttl + ', ' + row.after_rtt_ms + 'ms)')
							: (row.after_err || '-');
						return E('tr', { 'class': row.hijacked ? 'mp-risk-row' : '' }, [
							E('td', { style: 'font-weight:600;' }, row.resolver),
							E('td', {}, badge(row.proto, row.encrypted ? 'info' : 'warn')),
							E('td', { 'class': 'mp-mono', style: 'font-size:11.5px;' }, bTxt),
							E('td', { 'class': 'mp-mono', style: 'font-weight:700;font-size:11.5px;' }, aTxt),
							E('td', {}, row.hijacked
								? badge('被劫持至光猫', 'bad')
								: (row.after_err ? badge('异常/超时', 'warn') : badge(row.encrypted ? '加密免疫' : '未被劫持', 'ok')))
						]);
					}))
				])
			]) : ''
		]);

		return E('div', {}, [sandboxCard, dnscheatCard, dnsCheckCard, ebtCard, snapCard]);
	},

	// ======================== TAB 7: KERNEL LAB (hredirect / pktpolicy / urlRedir) ========================
	renderTabLab: function () {
		var self = this;
		var st = this.lastStatus || {};
		var m = st.metrics || {};
		var caps = st.caps || this.lastCaps || {};
		var lab = st.lab || {};
		var hr = lab.hredirect || {};
		var pol = lab.pktpolicy || {};
		var ufr = lab.urlredir || {};
		var sc = lab.safecat || {};
		var catalog = lab.app_catalog || [];
		var cfg = this.labCfg;
		var defaultLanding = 'http://' + window.location.hostname + ':19080/';
		if (!cfg.hr_location) cfg.hr_location = defaultLanding;
		if (!cfg.uf_url) cfg.uf_url = defaultLanding;

		var durPresets = [[60, '1分钟'], [180, '3分钟'], [300, '5分钟'], [600, '10分钟'], [1800, '30分钟']];
		var makeDurPicker = function (key) {
			return E('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;align-items:center;' }, [
				E('input', {
					type: 'number', min: '10', max: '1800', value: String(cfg[key]), style: 'width:76px;flex:0 0 76px;',
					'change': function (ev) {
						var n = parseInt(ev.target.value, 10) || 180;
						if (n < 10) n = 10;
						if (n > 1800) n = 1800;
						cfg[key] = n;
						ev.target.value = String(n);
					}
				})
			].concat(durPresets.map(function (pair) {
				var sec = pair[0];
				return E('button', {
					'class': 'cbi-button' + (cfg[key] === sec ? ' cbi-button-action' : ''),
					style: 'padding:3px 8px;font-size:12px;',
					'click': function () { cfg[key] = sec; self.rerenderTabBody(); }
				}, pair[1]);
			})));
		};

		// ---- Card 1: b01odmv3 hredirect (Bridge PPPoE HTTP 302) ----
		var hrCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '单域名 HTTP 302 强跳 (b01odmv3 · hredirect)'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					hr.active
						? badge('运行中 · 剩余 ' + fmtDur(hr.expires_in_sec || 0) + ' · 已跳转 ' + (hr.send_cnt || 0) + ' 次', 'bad')
						: badge('未开启', 'mute'),
					badge('内核 m01-b01 · 路由模式转发触发', 'info')
				])
			]),
			E('div', { 'class': 'mp-note' }, '利用光猫 m01-b01.ko 内核引擎针对单个指定 HTTP 域名原地返回 302 跳转（不改 DNS）。实测中兴 ctSgw 转发钩子仅在光猫路由模式 / 三层 IPv4 转发时触发；桥接 PPPoE 实机演示请使用【DNS 与备份】中的「单设备实机劫持体验」。启动时自动纯内存拉起驱动，零改闪存、到期自动清空。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '目标 HTTP 域名（仅拦截此域名）'),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;align-items:center;' }, [
						E('input', {
							type: 'text', value: cfg.hr_host, placeholder: '如 neverssl.com', style: 'flex:1 1 150px;',
							'input': function (ev) { cfg.hr_host = ev.target.value; }
						})
					].concat(['neverssl.com', 'example.com', 'httpforever.com'].map(function (d) {
						return E('button', {
							'class': 'cbi-button' + (cfg.hr_host === d ? ' cbi-button-action' : ''),
							style: 'padding:3px 7px;font-size:11.5px;',
							'click': function () { cfg.hr_host = d; self.rerenderTabBody(); }
						}, d);
					})))
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '匹配路径前缀 (URI)'),
					E('input', {
						type: 'text', value: cfg.hr_uri, placeholder: '/',
						'input': function (ev) { cfg.hr_uri = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '302 跳转目标地址 (Location)'),
					E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
						E('input', {
							type: 'text', value: cfg.hr_location, style: 'flex:1 1 0;min-width:0;',
							'input': function (ev) { cfg.hr_location = ev.target.value; }
						}),
						E('button', {
							'class': 'cbi-button', style: 'padding:3px 8px;font-size:12px;',
							'click': function () { cfg.hr_location = defaultLanding; self.rerenderTabBody(); }
						}, '用反诈页')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '持续时长（10–1800 秒，到点自动清空）'),
					makeDurPicker('hr_dur')
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button ' + (hr.active ? 'cbi-button-reset' : 'cbi-button-apply'),
					'disabled': self.hrBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						if (self.hrBusy) return;
						var stopping = !!hr.active;
						self.hrBusy = true;
						self.rerenderTabBody();
						var p = stopping
							? callApi('lab_hredirect_stop')
							: callApi('lab_hredirect_start', {
								host: (cfg.hr_host || '').trim(),
								uri: (cfg.hr_uri || '/').trim(),
								location: (cfg.hr_location || defaultLanding).trim(),
								duration_sec: cfg.hr_dur
							});
						return p.then(function (r) {
							ui.addNotification(null, E('p', stopping
								? '已关闭单域名 302 强跳并清空内核规则。'
								: (r.ok ? ('已开启单域名 302 强跳：' + cfg.hr_host + ' → ' + cfg.hr_location + '（' + fmtDur(cfg.hr_dur) + '后自动关闭）') : ('启动失败: ' + (r.error || '')))), r.ok ? 'info' : 'danger');
							return self.refreshStatusOnly(true);
						}).then(function () {
							self.hrBusy = false;
							self.rerenderTabBody();
						}, function () {
							self.hrBusy = false;
							self.rerenderTabBody();
						});
					})
				}, self.hrBusy ? (hr.active ? '正在停止...' : '正在开启...') : (hr.active ? '停止 302 强跳' : '开启单域名 302 强跳')),
				hr.active ? E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						return callApi('lab_status').then(function (r) {
							if (r && r.lab && self.lastStatus) self.lastStatus.lab = r.lab;
							self.rerenderTabBody();
						});
					})
				}, '刷新内核命中数') : ''
			])
		]);

		// ---- Card 2: b01odmv3 pktpolicy (Bridge PPPoE App / Port Kernel Drop/FIN) ----
		var toggleAppId = function (id, on) {
			var idx = cfg.pol_app_ids.indexOf(id);
			if (on && idx < 0) cfg.pol_app_ids.push(id);
			if (!on && idx >= 0) cfg.pol_app_ids.splice(idx, 1);
		};
		var totalCatalogCount = (self.fullAppCatalog && self.fullAppCatalog.total) || lab.app_catalog_total || 417;
		var appNameMap = {};
		catalog.forEach(function (a) { appNameMap[a.id] = a.name; });
		if (self.fullAppCatalog && self.fullAppCatalog.items) {
			self.fullAppCatalog.items.forEach(function (a) { appNameMap[a.id] = a.name; });
		}
		var quickIds = [40931, 17455, 11381, 11271, 11280, 9222, 9228, 25726, 25616, 25615, 40415, 41206];
		var quickList = catalog.filter(function (a) { return quickIds.indexOf(a.id) >= 0; });
		if (quickList.length === 0) quickList = catalog.slice(0, 12);
		var polHits = pol.recent_hits || [];
		var polCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '按 App / 端口内核定向掐流 (b01odmv3 · pktpolicy)'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					pol.active
						? badge('生效中 · ' + (pol.policy_action || 'drop') + ' · 剩余 ' + fmtDur(pol.expires_in_sec || 0) + ' · 命中 ' + (pol.total_hits || 0) + ' 包', 'bad')
						: badge('未开启', 'mute'),
					badge('内置 ' + totalCatalogCount + ' 款 DPI 应用库 · 路由模式转发触发', 'info')
				])
			]),
			E('div', { 'class': 'mp-note' }, '调用 m01-b01.ko 内置 ' + totalCatalogCount + ' 款应用 DPI 特征库，在光猫内核对选定 App 或端口执行静默丢包 (drop)、TCP 强拆 (fin) 或仅统计 (continue)。点右侧按钮可直接打开全部 ' + totalCatalogCount + ' 款应用清单，支持搜索、分类筛选与上下滑动点选。实测中兴 ctSgw 转发钩子在光猫路由模式 / 三层 IPv4 转发下直接生效；纯桥接 PPPoE 帧不触发该主动拦截钩子。'),
			E('div', { 'class': 'mp-toggles', style: 'margin-bottom:8px;justify-content:space-between;' }, [
				E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;flex:1 1 360px;' }, [
					E('strong', { style: 'font-size:12px;' }, '高频速选：')
				].concat(quickList.map(function (a) {
					var chk = E('input', {
						type: 'checkbox',
						'change': function (ev) { toggleAppId(a.id, ev.target.checked); self.rerenderTabBody(); }
					});
					chk.checked = cfg.pol_app_ids.indexOf(a.id) >= 0;
					return E('label', { style: 'display:inline-flex;align-items:center;gap:4px;font-size:12px;cursor:pointer;' }, [chk, a.name]);
				}))),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'disabled': self.appPickerBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						return self.openAppPickerModal();
					})
				}, self.appPickerBusy ? '正在加载应用库...' : ('浏览全部 ' + totalCatalogCount + ' 款应用... (已选 ' + cfg.pol_app_ids.length + ')'))
			]),
			E('div', { 'class': 'mp-row', style: 'margin-bottom:10px;padding:6px 10px;border-radius:6px;background:rgba(148,163,184,.06);border:1px solid rgba(100,116,139,.18);' }, [
				E('span', { style: 'font-size:12px;font-weight:600;opacity:.8;' }, '当前已选应用 (' + cfg.pol_app_ids.length + ')：')
			].concat(cfg.pol_app_ids.length === 0
				? [E('span', { style: 'font-size:12px;opacity:.6;' }, '未勾选任何应用（可点击上方“浏览全部 ' + totalCatalogCount + ' 款应用”或直接勾选高频应用）')]
				: cfg.pol_app_ids.map(function (aid) {
					return E('span', { 'class': 'mp-chip' }, [
						(appNameMap[aid] || ('AppID:' + aid)),
						E('span', {
							'class': 'mp-chip-x',
							'title': '移除',
							'click': function () {
								toggleAppId(aid, false);
								self.rerenderTabBody();
							}
						}, '×')
					]);
				}).concat([
					E('button', {
						'class': 'cbi-button',
						style: 'padding:1px 8px;font-size:11.5px;margin-left:auto;',
						'click': function () { cfg.pol_app_ids = []; self.rerenderTabBody(); }
					}, '清空已选')
				]))),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '内核处置动作'),
					E('select', {
						'change': function (ev) { cfg.pol_action = ev.target.value; }
					}, [
						E('option', { value: 'drop', selected: cfg.pol_action === 'drop' ? 'selected' : null }, '静默丢包断网 (drop)'),
						E('option', { value: 'fin', selected: cfg.pol_action === 'fin' ? 'selected' : null }, 'TCP 强制拆链 (fin)'),
						E('option', { value: 'continue', selected: cfg.pol_action === 'continue' ? 'selected' : null }, '仅统计命中不拦截 (continue)')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '流量方向'),
					E('select', {
						'change': function (ev) { cfg.pol_direct = ev.target.value; }
					}, [
						E('option', { value: '', selected: cfg.pol_direct === '' ? 'selected' : null }, '双向 (出站 + 入站)'),
						E('option', { value: 'out', selected: cfg.pol_direct === 'out' ? 'selected' : null }, '仅出站 (out)'),
						E('option', { value: 'in', selected: cfg.pol_direct === 'in' ? 'selected' : null }, '仅入站 (in)')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '高级选填：端口 / 目标 IP / 手动 AppID（逗号分隔）'),
					E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' }, [
						E('input', {
							type: 'text', value: cfg.pol_ports, placeholder: '端口 如 80,8080', style: 'flex:1 1 100px;',
							'input': function (ev) { cfg.pol_ports = ev.target.value; }
						}),
						E('input', {
							type: 'text', value: cfg.pol_ip_ports, placeholder: 'IP 如 1.1.1.1:443', style: 'flex:1 1 120px;',
							'input': function (ev) { cfg.pol_ip_ports = ev.target.value; }
						}),
						E('input', {
							type: 'text', value: cfg.pol_custom_apps, placeholder: '额外 AppID（一般无需手填）', style: 'flex:1 1 110px;',
							'input': function (ev) { cfg.pol_custom_apps = ev.target.value; }
						})
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '持续时长（10–1800 秒，到点自动清空）'),
					makeDurPicker('pol_dur')
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button ' + (pol.active ? 'cbi-button-reset' : 'cbi-button-apply'),
					'disabled': self.polBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						if (self.polBusy) return;
						var stopping = !!pol.active;
						var appIds = cfg.pol_app_ids.slice();
						(cfg.pol_custom_apps || '').split(/[,\s]+/).forEach(function (s) {
							var n = parseInt(s, 10);
							if (n > 0 && appIds.indexOf(n) < 0) appIds.push(n);
						});
						var ports = [];
						(cfg.pol_ports || '').split(/[,\s]+/).forEach(function (s) {
							var n = parseInt(s, 10);
							if (n > 0 && n <= 65535) ports.push(n);
						});
						var ipPorts = (cfg.pol_ip_ports || '').split(/[,\s]+/).filter(function (s) { return !!s; });
						if (!stopping && appIds.length === 0 && ports.length === 0 && ipPorts.length === 0) {
							ui.addNotification(null, E('p', '请至少勾选一个应用，或填写端口 / 目标 IP。'), 'warning');
							return;
						}
						self.polBusy = true;
						self.rerenderTabBody();
						var p = stopping
							? callApi('lab_pktpolicy_stop')
							: callApi('lab_pktpolicy_start', {
								policy_action: cfg.pol_action,
								app_ids: appIds,
								ports: ports,
								ip_ports: ipPorts,
								direct: cfg.pol_direct,
								duration_sec: cfg.pol_dur
							});
						return p.then(function (r) {
							ui.addNotification(null, E('p', stopping
								? '已清除光猫内核定向策略。'
								: (r.ok ? ('内核策略已下发（动作 ' + cfg.pol_action + '，' + fmtDur(cfg.pol_dur) + '后自动清除）。') : ('下发失败: ' + (r.error || '')))), r.ok ? 'warning' : 'danger');
							return self.refreshStatusOnly(true);
						}).then(function () {
							self.polBusy = false;
							self.rerenderTabBody();
						}, function () {
							self.polBusy = false;
							self.rerenderTabBody();
						});
					})
				}, self.polBusy ? (pol.active ? '正在停止...' : '正在下发...') : (pol.active ? '停止并清空策略' : '开启内核定向策略')),
				pol.active ? E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						return callApi('lab_status').then(function (r) {
							if (r && r.lab && self.lastStatus) self.lastStatus.lab = r.lab;
							self.rerenderTabBody();
						});
					})
				}, '刷新命中明细') : ''
			]),
			polHits.length > 0 ? E('table', { 'class': 'mp-table', style: 'margin-top:6px;' }, [
				E('thead', {}, E('tr', {}, [E('th', {}, '时间'), E('th', {}, '源 → 目的'), E('th', {}, '识别应用'), E('th', {}, '动作')])),
				E('tbody', {}, polHits.slice(0, 15).map(function (h) {
					return E('tr', { 'class': 'mp-risk-row' }, [
						E('td', { 'class': 'mp-mono' }, fmtTime(h.ts)),
						E('td', { 'class': 'mp-mono' }, (h.sip || '') + ':' + (h.sport || '') + ' → ' + (h.dip || '') + ':' + (h.dport || '')),
						E('td', {}, badge(h.app_name || ('AppID ' + h.appid), 'info')),
						E('td', { 'class': 'mp-mono' }, String(h.action))
					]);
				}))
			]) : ''
		]);

		// ---- Card 3: Native urlRedir / urlfilter (4th Kernel Engine) ----
		var ufLive = self.lastUrlFilter || {};
		var ufOn = (m.url_redir_enable === 1) || !!ufr.active || (ufLive.url_redir_enable === 1);
		var ufCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '原生内核 URL 强跳与过滤引擎 (urlRedir / urlfilter)'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					ufOn
						? badge('urlRedir=1' + (ufr.expires_in_sec > 0 ? (' · 剩余 ' + fmtDur(ufr.expires_in_sec)) : ''), 'bad')
						: badge('urlRedir=0 (已关闭)', 'ok'),
					badge('仅普通 IP 帧 / 路由模式生效', 'mute')
				])
			]),
			E('div', { 'class': 'mp-note' }, '光猫第 4 套原生内核引擎（对应 /proc/urlRedir_enable、/proc/urlRedir_url 及 /proc/net/urlfilter/*）。纯内存切换不写闪存，到期自动归零。在光猫路由模式或直连普通 IPv4 流量下生效；桥接 PPPoE 模式下请使用上方 hredirect。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '内核强跳目标地址 (/proc/urlRedir_url)'),
					E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
						E('input', {
							type: 'text', value: cfg.uf_url, style: 'flex:1 1 0;min-width:0;',
							'input': function (ev) { cfg.uf_url = ev.target.value; }
						}),
						E('button', {
							'class': 'cbi-button', style: 'padding:3px 8px;font-size:12px;',
							'click': function () { cfg.uf_url = defaultLanding; self.rerenderTabBody(); }
						}, '用反诈页')
					])
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '持续时长（10–1800 秒，到点自动归零）'),
					makeDurPicker('uf_dur')
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button ' + (ufOn ? 'cbi-button-reset' : 'cbi-button-apply'),
					'disabled': self.ufBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						if (self.ufBusy) return;
						var stopping = !!ufOn;
						self.ufBusy = true;
						self.rerenderTabBody();
						return callApi('lab_urlredir_set', {
							enable: !stopping,
							redirect_url: (cfg.uf_url || defaultLanding).trim(),
							duration_sec: cfg.uf_dur
						}).then(function (r) {
							ui.addNotification(null, E('p', stopping
								? '已关闭内核 urlRedir 并清空跳转地址。'
								: (r.ok ? ('内核 urlRedir 已置 1（' + fmtDur(cfg.uf_dur) + '后自动归零）。') : ('设置失败: ' + (r.error || '')))), r.ok ? 'info' : 'danger');
							return Promise.all([self.refreshStatusOnly(true), callApi('lab_urlfilter_status')]);
						}).then(function (arr) {
							if (arr && arr[1] && arr[1].ok) self.lastUrlFilter = arr[1];
							self.ufBusy = false;
							self.rerenderTabBody();
						}, function () {
							self.ufBusy = false;
							self.rerenderTabBody();
						});
					})
				}, self.ufBusy ? '执行中...' : (ufOn ? '关闭 urlRedir (归零)' : '开启内核 urlRedir')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, function () {
						return callApi('lab_urlfilter_status').then(function (r) {
							if (r && r.ok) self.lastUrlFilter = r;
							self.rerenderTabBody();
						});
					})
				}, '读取内核 /proc 状态')
			]),
			E('table', { 'class': 'mp-table', style: 'margin-top:6px;' }, [
				E('tbody', {}, [
					E('tr', {}, [
						E('th', { style: 'width:180px;' }, '/proc/urlRedir_enable'),
						E('td', { 'class': 'mp-mono' }, String(ufLive.url_redir_enable !== undefined ? ufLive.url_redir_enable : (m.url_redir_enable || 0))),
						E('th', { style: 'width:180px;' }, '/proc/urlRedir_url'),
						E('td', { 'class': 'mp-mono' }, ufLive.url_redir_url || ufr.redirect_url || '(空)')
					]),
					E('tr', {}, [
						E('th', {}, '/proc/net/urlfilter/mode'),
						E('td', { 'class': 'mp-mono' }, ufLive.uf_mode || '(未配置)'),
						E('th', {}, 'urlfilter 黑/白名单'),
						E('td', { 'class': 'mp-mono' }, '黑: ' + (ufLive.uf_black || '空') + ' | 白: ' + (ufLive.uf_trust || '空'))
					])
				])
			])
		]);

		// ---- Card 4: SafeCat ipset IP Block Lab ----
		var isBridge = caps.wan_mode_summary === 'bridge';
		var scCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '安全猫 ipset 单目标 IP 封禁实验 (safecat / safecatv6 · safeCat_filter)'),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					sc.active
						? badge('生效中 · ' + ((sc.ips || []).length) + ' 个IP · 剩余 ' + fmtDur(sc.expires_in_sec || 0) + ' · 拦截 ' + (sc.drop_pkts || 0) + ' 包', 'bad')
						: badge('未开启', 'mute'),
					badge(isBridge ? '纯桥接下仅对三层流量有效 · 路由模式可直接拦截上网' : '路由模式可用', isBridge ? 'warn' : 'ok')
				])
			]),
			E('div', { 'class': 'mp-note' }, '通过向光猫内核预置的 safecat / safecatv6 集合临时注入目标公网 IP 进行 DROP 测试（强白名单校验：自动禁止回环、光猫管理 /24 网段及软路由回连 IP，到期自动从集合精确删除）。'),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '测试目标 IPv4 / IPv6（逗号或空格分隔）'),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;align-items:center;' }, [
						E('input', {
							type: 'text', value: cfg.sc_ips, placeholder: '如 1.1.1.1, 223.5.5.5', style: 'flex:1 1 160px;',
							'input': function (ev) { cfg.sc_ips = ev.target.value; }
						})
					].concat(['1.1.1.1', '8.8.8.8', '223.5.5.5'].map(function (ip) {
						return E('button', {
							'class': 'cbi-button' + (cfg.sc_ips === ip ? ' cbi-button-action' : ''),
							style: 'padding:3px 7px;font-size:11.5px;',
							'click': function () { cfg.sc_ips = ip; self.rerenderTabBody(); }
						}, ip);
					})))
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '持续时长（10–1800 秒，到点自动删除）'),
					makeDurPicker('sc_dur')
				])
			]),
			E('div', { 'class': 'mp-row' }, [
				E('button', {
					'class': 'cbi-button ' + (sc.active ? 'cbi-button-reset' : 'cbi-button-apply'),
					'disabled': self.scBusy ? 'disabled' : null,
					'click': ui.createHandlerFn(this, function () {
						if (self.scBusy) return;
						var stopping = !!sc.active;
						self.scBusy = true;
						self.rerenderTabBody();
						var ips = (cfg.sc_ips || '').split(/[\s,;]+/).map(function (s) { return s.trim(); }).filter(Boolean);
						var p = stopping
							? callApi('lab_safecat_stop')
							: callApi('lab_safecat_start', { ips: ips, duration_sec: cfg.sc_dur });
						return p.then(function (r) {
							self.scBusy = false;
							ui.addNotification(null, E('p', stopping
								? '已清除本次实验加入 safecat / safecatv6 的测试 IP。'
								: (r.ok ? ('已加入 safecat 集合（' + fmtDur(cfg.sc_dur) + '后自动移除）。') : ('开启失败: ' + (r.error || '')))), r.ok ? 'info' : 'danger');
							return self.refreshStatusOnly(true);
						}, function () {
							self.scBusy = false;
							self.rerenderTabBody();
						});
					})
				}, self.scBusy ? '执行中...' : (sc.active ? '停止并清除测试 IP' : '加入 safecat 封禁实验'))
			])
		]);

		return E('div', {}, [hrCard, polCard, ufCard, scCard]);
	},

	// ======================== TAB 8: MODEM WEB TERMINAL ========================
	appendTermText: function (txt) {
		// Strip basic ANSI escape codes for clean plain monospace rendering
		var clean = String(txt || '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/\r/g, '');
		this.termBuffer = (this.termBuffer + clean).slice(-32000);
		if (this.termOutEl) {
			this.termOutEl.textContent = this.termBuffer;
			this.termOutEl.scrollTop = this.termOutEl.scrollHeight;
		}
	},

	connectTermWS: function () {
		var self = this;
		if (self.termWS) {
			try { self.termWS.close(); } catch (e) {}
			self.termWS = null;
		}
		var wsUrl = 'ws://' + window.location.hostname + ':19080/__mp_term_ws';
		try {
			var ws = new WebSocket(wsUrl);
			self.termWS = ws;
			ws.onopen = function () {
				self.termConnected = true;
				self.rerenderTabBody();
			};
			ws.onmessage = function (ev) {
				self.appendTermText(ev.data);
			};
			ws.onerror = function () {
				self.appendTermText('\n[连接异常] WebSocket 连接失败，请确认可访问 ' + wsUrl + '（也可直接使用下方命令输入框以单条执行模式运行）\n');
			};
			ws.onclose = function () {
				self.termConnected = false;
				self.termWS = null;
				self.appendTermText('\n[已断开终端连接]\n');
				if (self.activeTab === 'term') self.rerenderTabBody();
			};
		} catch (e) {
			self.appendTermText('\n[错误] ' + String(e) + '\n');
		}
	},

	disconnectTermWS: function () {
		if (this.termWS) {
			try { this.termWS.close(); } catch (e) {}
			this.termWS = null;
		}
		this.termConnected = false;
		this.rerenderTabBody();
	},

	sendTermCmd: function (cmd) {
		var self = this;
		if (!cmd) return;
		if (self.termWS && self.termConnected && self.termWS.readyState === 1) {
			self.termWS.send(cmd + '\n');
			return;
		}
		self.appendTermText('\n/ # ' + cmd + '\n');
		callApi('term_exec', { cmd: cmd }).then(function (r) {
			if (r && r.output) self.appendTermText(r.output + '\n');
			else if (r && r.error) self.appendTermText('[错误] ' + r.error + '\n');
			else self.appendTermText('(无输出)\n');
		});
	},

	renderTabTerm: function () {
		var self = this;
		var quickCmds = [
			['温度/电压', 'cat /proc/tempsensor'],
			['光功率', 'opticaltst -getpara'],
			['PON 状态', 'ct_getPonStat'],
			['运行进程', 'ps'],
			['内核模块', 'lsmod'],
			['内存与负载', 'free; cat /proc/loadavg'],
			['桥接规则', 'ebtables -t nat -L --Lc'],
			['WAN 配置表', 'sendcmd 1 DB p WANC'],
			['SAF 容器列表', 'lxc-ls -P /opt/upt/framework 2>/dev/null || ls /opt/upt/apps/apps/opt/preinstall']
		];

		var outEl = E('pre', { 'class': 'mp-term-box' }, this.termBuffer || '提示：点击「连接实时终端」自动登录光猫 Shell；未连接时直接点快捷指令或输入命令也可单条执行。\n');
		this.termOutEl = outEl;
		setTimeout(function () { outEl.scrollTop = outEl.scrollHeight; }, 0);

		var cmdInput = E('input', {
			type: 'text',
			placeholder: '输入光猫 Shell 命令后按回车执行（如 ls /proc、cat /proc/meminfo）...',
			style: 'flex:1 1 260px;font-family:ui-monospace,Consolas,monospace;',
			'keydown': function (ev) {
				if (ev.key === 'Enter') {
					var v = ev.target.value;
					if (self.termConnected) {
						self.termWS.send(v + '\n');
					} else if (v.trim()) {
						self.sendTermCmd(v.trim());
					}
					ev.target.value = '';
				}
			}
		});

		return E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('h4', { style: 'margin:0;' }, '光猫网页终端 (零插件依赖 · Telnet 代理)'),
					self.termConnected ? badge('实时终端已连接', 'ok') : badge('未连接 (支持单条直执)', 'mute')
				]),
				E('div', { 'class': 'mp-row', style: 'margin:0;' }, [
					E('button', {
						'class': 'cbi-button ' + (self.termConnected ? 'cbi-button-reset' : 'cbi-button-apply'),
						'click': function () {
							if (self.termConnected) self.disconnectTermWS();
							else self.connectTermWS();
						}
					}, self.termConnected ? '断开终端' : '连接实时终端'),
					self.termConnected ? E('button', {
						'class': 'cbi-button',
						'click': function () {
							if (self.termWS && self.termWS.readyState === 1) self.termWS.send('\x03');
						}
					}, '发送 Ctrl+C') : '',
					E('button', {
						'class': 'cbi-button',
						'click': function () {
							self.termBuffer = '';
							if (self.termOutEl) self.termOutEl.textContent = '';
						}
					}, '清屏')
				])
			]),
			E('div', { 'class': 'mp-note' }, '直接由软路由后端代理光猫 Telnet 23 端口，不在光猫内运行额外进程或依赖 opmaintainv3/diagterm 插件，任意已开 Telnet 的中兴光猫均可开箱使用。'),
			E('div', { 'class': 'mp-row', style: 'margin-bottom:8px;' }, [
				E('strong', { style: 'font-size:12px;' }, '快捷命令：')
			].concat(quickCmds.map(function (pair) {
				return E('button', {
					'class': 'cbi-button',
					style: 'padding:2px 8px;font-size:12px;',
					'click': function () { self.sendTermCmd(pair[1]); }
				}, pair[0]);
			}))),
			outEl,
			E('div', { 'class': 'mp-row', style: 'margin-top:8px;margin-bottom:0;' }, [
				cmdInput,
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function () {
						var v = cmdInput.value;
						if (self.termConnected) {
							self.termWS.send(v + '\n');
						} else if (v.trim()) {
							self.sendTermCmd(v.trim());
						}
						cmdInput.value = '';
						cmdInput.focus();
					}
				}, '发送命令')
			])
		]);
	},

	// ======================== TAB 9: SETTINGS & COMPATIBILITY ========================
	syncCfgFormFromProfile: function (p) {
		if (!p) return;
		this.cfgForm.id = p.id || '';
		this.cfgForm.name = p.name || '';
		this.cfgForm.modem_host = p.modem_host || '192.168.1.1';
		this.cfgForm.modem_port = p.modem_port || '23';
		this.cfgForm.modem_user = p.modem_user || 'root';
		this.cfgForm.modem_pass = '';
		this.cfgForm.bind_iface = p.bind_iface || '';
		this.cfgForm.ingest_addr = p.ingest_addr || '';
		this.cfgForm.has_password = !!p.has_password;
		this.cfgForm.is_new = false;
	},

	syncCfgFormFromServer: function (cfg) {
		if (!cfg) return;
		var profiles = Array.isArray(cfg.profiles) ? cfg.profiles : [];
		var active = null;
		for (var i = 0; i < profiles.length; i++) {
			if (profiles[i].id === cfg.active_profile_id || profiles[i].active) {
				active = profiles[i];
				break;
			}
		}
		if (active) {
			this.syncCfgFormFromProfile(active);
			return;
		}
		this.cfgForm.id = cfg.active_profile_id || 'default';
		this.cfgForm.name = cfg.active_profile_name || '默认光猫';
		this.cfgForm.modem_host = cfg.modem_host || '192.168.1.1';
		this.cfgForm.modem_port = cfg.modem_port || '23';
		this.cfgForm.modem_user = cfg.modem_user || 'root';
		this.cfgForm.modem_pass = '';
		this.cfgForm.bind_iface = cfg.bind_iface || '';
		this.cfgForm.ingest_addr = cfg.ingest_addr || '';
		this.cfgForm.has_password = !!cfg.has_password;
		this.cfgForm.is_new = false;
	},

	renderTabSettings: function () {
		var self = this;
		var st = this.lastStatus || {};
		var cfg = this.lastConfig || {};
		var caps = this.lastCaps || st.caps || {};
		var f = this.cfgForm;
		var profiles = Array.isArray(cfg.profiles) ? cfg.profiles : [];
		var fleet = Array.isArray(st.fleet) ? st.fleet : [];
		var fleetMap = {};
		fleet.forEach(function (it) { fleetMap[it.id] = it; });

		var wanModeLabel = {
			bridge: '纯桥接模式 (Bridge)',
			router: '光猫拨号路由模式 (Router)',
			mixed: '桥接 + 路由混合模式',
			unknown: '未探测 / 未知'
		}[caps.wan_mode_summary || 'unknown'] || (caps.wan_mode_summary || '未知');
		var wanModeTone = caps.wan_mode_summary === 'router' ? 'ok' : (caps.wan_mode_summary === 'bridge' ? 'info' : 'warn');

		var capRow = function (name, ok, scope, desc) {
			return E('tr', {}, [
				E('td', { style: 'font-weight:700;white-space:nowrap;' }, name),
				E('td', { style: 'white-space:nowrap;' }, ok ? badge('支持', 'ok') : badge('不支持 / 未检出', 'mute')),
				E('td', { style: 'white-space:nowrap;' }, scope),
				E('td', { style: 'font-size:12px;line-height:1.45;' }, desc)
			]);
		};

		var profilesCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, '已保存光猫列表（支持双宽带 / 多 WAN）'),
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					disabled: self.cfgBusy ? 'disabled' : null,
					'click': function () {
						var idx = profiles.length + 1;
						self.cfgForm = {
							id: '',
							name: '光猫 ' + idx,
							modem_host: '192.168.' + idx + '.1',
							modem_port: '23',
							modem_user: 'root',
							modem_pass: '',
							bind_iface: '',
							ingest_addr: '',
							has_password: false,
							is_new: true
						};
						self.rerenderTabBody();
					}
				}, '+ 新增光猫')
			]),
			E('div', { 'class': 'mp-note' }, '可添加多台光猫并在顶部栏或总览页一键切换；总览页会自动并排展示所有光猫的在线与光功率状态。若多台光猫都是 192.168.1.1，可为每台填写各自的「指定出口网卡」（如 eth1 / eth2）独立访问。'),
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '名称'),
					E('th', {}, '管理地址'),
					E('th', {}, '出口网卡'),
					E('th', {}, '回连地址'),
					E('th', {}, '状态'),
					E('th', {}, '操作')
				])),
				E('tbody', {}, (profiles.length ? profiles : [{
					id: cfg.active_profile_id || 'default',
					name: cfg.active_profile_name || '默认光猫',
					modem_host: cfg.modem_host || '192.168.1.1',
					modem_port: cfg.modem_port || '23',
					modem_user: cfg.modem_user || 'root',
					has_password: cfg.has_password,
					bind_iface: cfg.bind_iface || '',
					ingest_addr: cfg.ingest_addr || '',
					resolved_ingest: cfg.resolved_ingest || '-',
					active: true
				}]).map(function (p) {
					var fi = fleetMap[p.id];
					var isAct = !!p.active || p.id === cfg.active_profile_id;
					var stCell = fi ? (fi.online ? badge('在线', 'ok') : (fi.updated_at ? badge('离线', 'bad') : badge('待采样', 'mute')))
						: (isAct && caps.online ? badge('在线', 'ok') : badge('未探测', 'mute'));
					return E('tr', { style: isAct ? 'background:rgba(37,99,235,.07);' : '' }, [
						E('td', { style: 'font-weight:700;' }, [p.name || p.id, isAct ? ' ' : '', isAct ? badge('当前', 'info') : '']),
						E('td', { 'class': 'mp-mono' }, p.modem_host + ':' + (p.modem_port || '23')),
						E('td', { 'class': 'mp-mono' }, p.bind_iface || '自动路由'),
						E('td', { 'class': 'mp-mono' }, p.resolved_ingest || p.ingest_addr || '自动探测'),
						E('td', {}, stCell),
						E('td', {}, E('div', { 'class': 'mp-row', style: 'margin:0;gap:5px;' }, [
							!isAct ? E('button', {
								'class': 'cbi-button cbi-button-apply',
								style: 'padding:2px 8px;font-size:12px;',
								disabled: self.switchBusy ? 'disabled' : null,
								'click': function () { self.switchModemProfile(p.id); }
							}, '切换为当前') : '',
							E('button', {
								'class': 'cbi-button',
								style: 'padding:2px 8px;font-size:12px;',
								'click': function () {
									self.syncCfgFormFromProfile(p);
									self.rerenderTabBody();
								}
							}, '编辑'),
							profiles.length > 1 ? E('button', {
								'class': 'cbi-button cbi-button-reset',
								style: 'padding:2px 8px;font-size:12px;',
								disabled: self.cfgBusy ? 'disabled' : null,
								'click': function () {
									if (!window.confirm('确认删除光猫配置「' + (p.name || p.id) + ' (' + p.modem_host + ')」？')) return;
									self.cfgBusy = true;
									self.rerenderTabBody();
									callApi('profile_delete', { id: p.id }).then(function (r) {
										self.cfgBusy = false;
										if (r && r.ok) {
											if (r.config) {
												self.lastConfig = r.config;
												self.syncCfgFormFromServer(r.config);
											}
											if (r.caps) self.lastCaps = r.caps;
											ui.addNotification(null, E('p', '已删除光猫配置：' + (p.name || p.id)), 'info');
											return self.refreshAdmin();
										} else {
											ui.addNotification(null, E('p', '删除失败：' + ((r && r.error) || '未知错误')), 'danger');
											self.rerenderTabBody();
										}
									}).catch(function (e) {
										self.cfgBusy = false;
										ui.addNotification(null, E('p', '删除异常：' + e.message), 'danger');
										self.rerenderTabBody();
									});
								}
							}, '删除') : ''
						]))
					]);
				}))
			])
		]);

		var formCard = E('div', { 'class': 'mp-card' }, [
			E('div', { 'class': 'mp-row', style: 'justify-content:space-between;' }, [
				E('h4', { style: 'margin:0;' }, f.is_new ? '新增光猫连接配置' : ('编辑光猫配置：' + (f.name || f.id || '当前光猫'))),
				f.is_new ? badge('新增模式', 'info') : (caps.online ? badge('已连接 ' + (caps.model_name || 'ZTE ONT'), 'ok') : badge('未连接光猫', 'bad'))
			]),
			E('div', { 'class': 'mp-note' }, '填入已开启 Telnet 的中兴光猫地址与凭据即可跨设备复用。密码留空保存时会保留已存储密码；回连监听地址留空则由软路由按路由表自动探测。'),
			E('div', { 'class': 'mp-row', style: 'margin-bottom:10px;' }, [
				E('strong', { style: 'font-size:12px;' }, '快捷预设：'),
				E('button', {
					'class': 'cbi-button',
					style: 'padding:2px 8px;font-size:12px;',
					'click': function () {
						f.modem_host = '192.168.1.1';
						f.modem_port = '23';
						f.modem_user = 'root';
						f.modem_pass = 'Zte521';
						self.rerenderTabBody();
					}
				}, '中兴固化默认 (root / Zte521)'),
				E('button', {
					'class': 'cbi-button',
					style: 'padding:2px 8px;font-size:12px;',
					'click': function () {
						f.modem_host = '192.168.1.1';
						f.modem_port = '23';
						f.modem_user = 'root';
						f.modem_pass = '';
						self.rerenderTabBody();
					}
				}, '重置地址为 192.168.1.1:23'),
				E('button', {
					'class': 'cbi-button',
					style: 'padding:2px 8px;font-size:12px;',
					'click': function () {
						f.ingest_addr = '';
						self.rerenderTabBody();
					}
				}, '回连地址改为自动探测'),
				f.is_new ? E('button', {
					'class': 'cbi-button',
					style: 'padding:2px 8px;font-size:12px;',
					'click': function () {
						self.syncCfgFormFromServer(cfg);
						self.rerenderTabBody();
					}
				}, '取消新增') : ''
			]),
			E('div', { 'class': 'mp-form-grid' }, [
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '光猫备注名称'),
					E('input', {
						type: 'text',
						value: f.name,
						placeholder: '例如：电信宽带1 / F7015TV3-副线',
						'input': function (ev) { f.name = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '光猫管理 IP (IPv4)'),
					E('input', {
						type: 'text',
						value: f.modem_host,
						placeholder: '192.168.1.1',
						'input': function (ev) { f.modem_host = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'Telnet 端口'),
					E('input', {
						type: 'text',
						value: f.modem_port,
						placeholder: '23',
						'input': function (ev) { f.modem_port = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'Telnet 用户名'),
					E('input', {
						type: 'text',
						value: f.modem_user,
						placeholder: 'root',
						'input': function (ev) { f.modem_user = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, 'Telnet 密码' + (!f.is_new && f.has_password ? ' (已保存，留空保持不变)' : '')),
					E('input', {
						type: 'password',
						value: f.modem_pass,
						placeholder: (!f.is_new && f.has_password) ? '••••••••（留空不修改）' : '输入 Telnet 登录密码',
						'input': function (ev) { f.modem_pass = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '指定出口网卡 (可选，双猫同 IP 时必填)'),
					E('input', {
						type: 'text',
						value: f.bind_iface,
						placeholder: '留空自动路由（双猫同 192.168.1.1 可填 eth1 / eth2）',
						'input': function (ev) { f.bind_iface = ev.target.value; }
					})
				]),
				E('div', { 'class': 'mp-field' }, [
					E('label', {}, '软路由回连监听地址 (可选)'),
					E('input', {
						type: 'text',
						value: f.ingest_addr,
						placeholder: '留空自动探测（当前: ' + (cfg.detected_ingest_ip ? (cfg.detected_ingest_ip + ':9900') : '未探测到路由') + '）',
						'input': function (ev) { f.ingest_addr = ev.target.value; }
					})
				])
			]),
			E('div', { 'class': 'mp-row', style: 'margin-top:6px;' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					disabled: self.cfgBusy ? 'disabled' : null,
					'click': function () {
						if (self.cfgBusy) return;
						self.cfgBusy = true;
						self.rerenderTabBody();
						callApi('profile_upsert', {
							id: f.is_new ? '' : (f.id || ''),
							name: (f.name || '').trim(),
							modem_host: (f.modem_host || '').trim(),
							modem_port: (f.modem_port || '23').trim(),
							modem_user: (f.modem_user || 'root').trim(),
							modem_pass: f.modem_pass || '',
							bind_iface: (f.bind_iface || '').trim(),
							ingest_addr: (f.ingest_addr || '').trim(),
							activate: true
						}).then(function (r) {
							self.cfgBusy = false;
							if (r && r.ok) {
								self.lastConfig = r.config || self.lastConfig;
								self.lastCaps = r.caps || self.lastCaps;
								self.syncCfgFormFromServer(self.lastConfig);
								var online = r.caps && r.caps.online;
								ui.addNotification(null, E('p', online
									? ('配置已保存并成功连接光猫：' + (r.caps.model_name || '') + ' (' + (r.caps.arch || '') + ')。如使用工具临时开启的 Telnet，请前往「LAN 与安全」固化永久 Telnet 与固定密码防止重启失效。')
									: ('配置已保存，但连接光猫失败：' + ((r.caps && r.caps.error) || '请检查 IP/端口/密码及网线连通性'))),
									online ? 'info' : 'warning');
								return self.refreshAdmin();
							} else {
								ui.addNotification(null, E('p', '保存失败：' + ((r && r.error) || '未知错误')), 'danger');
								self.rerenderTabBody();
							}
						}).catch(function (e) {
							self.cfgBusy = false;
							ui.addNotification(null, E('p', '请求异常：' + e.message), 'danger');
							self.rerenderTabBody();
						});
					}
				}, self.cfgBusy ? '保存并探测中...' : (f.is_new ? '添加并切换至此光猫' : '保存并重连光猫')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					disabled: self.cfgBusy ? 'disabled' : null,
					'click': function () {
						if (self.cfgBusy) return;
						self.cfgBusy = true;
						self.rerenderTabBody();
						callApi('cfg_test').then(function (r) {
							self.cfgBusy = false;
							if (r && r.caps) self.lastCaps = r.caps;
							if (r && r.config) self.lastConfig = r.config;
							var ok = r && r.ok;
							var reachTxt = '不可达';
							if (r && r.caps) {
								var pok = r.caps.ingest_probe_ok || 0;
								var ptot = r.caps.ingest_probe_total || 3;
								if (r.caps.ingest_reach_ok) {
									reachTxt = '可达 (' + pok + '/' + ptot + ')';
								} else if (pok > 0) {
									reachTxt = '不稳定 (' + pok + '/' + ptot + '，疑似 VLAN RST)';
								} else {
									reachTxt = '不可达 (0/' + ptot + ')';
								}
							}
							ui.addNotification(null, E('p', ok
								? ('体检通过：' + (r.caps.model_name || 'ZTE') + ' / ' + (r.caps.arch || '-') + '，回连通道 ' + reachTxt)
								: ('连通性体检失败：' + ((r && r.caps && r.caps.error) || (r && r.error) || '光猫不可达'))),
								ok ? (r.caps && r.caps.ingest_reach_ok ? 'info' : 'warning') : 'danger');
							return self.refreshAdmin();
						}).catch(function (e) {
							self.cfgBusy = false;
							ui.addNotification(null, E('p', '体检异常：' + e.message), 'danger');
							self.rerenderTabBody();
						});
					}
				}, self.cfgBusy ? '体检中...' : '一键连通性体检')
			]),
			E('div', { 'class': 'mp-note', style: 'margin-bottom:0;' },
				'配置文件：' + (cfg.config_path || '/etc/modem-probe/config.json') +
				'（权限 0600，仅本机可读）· 当前生效回连地址：' + (cfg.resolved_ingest || '-') +
				'（安全隔离：光猫侧 9900 端口仅允许 /api/ingest 与 /bundle/*，绝不暴露管理接口）。')
		]);

		var probeOK = caps.ingest_probe_ok || 0;
		var probeTotal = caps.ingest_probe_total || 3;
		var reachBadge;
		if (caps.ingest_reach_ok) {
			reachBadge = badge('回连可达 (' + probeOK + '/' + probeTotal + ' · ' + (cfg.resolved_ingest || '-') + ')', 'ok');
		} else if (probeOK > 0) {
			reachBadge = badge('回连不稳定 (' + probeOK + '/' + probeTotal + '，疑似单线复用 VLAN RST)', 'warn');
		} else {
			reachBadge = badge('回连不可达 (0/' + probeTotal + ')，请放行 9900/TCP', 'warn');
		}

		var siblings = caps.sibling_vlans || [];
		var missingZones = [];
		if (caps.modem_route_zone && !caps.modem_route_allowed) {
			missingZones.push(caps.modem_route_zone);
		}
		siblings.forEach(function (sv) {
			if (sv.firewall_zone && !sv.rule_allowed && missingZones.indexOf(sv.firewall_zone) === -1) {
				missingZones.push(sv.firewall_zone);
			}
		});
		var allZones = [];
		if (caps.modem_route_zone) allZones.push(caps.modem_route_zone);
		siblings.forEach(function (sv) {
			if (sv.firewall_zone && allZones.indexOf(sv.firewall_zone) === -1) allZones.push(sv.firewall_zone);
		});

		var vlanBanner = '';
		if (siblings.length > 0 || (!caps.ingest_reach_ok && caps.online)) {
			var sibDesc = siblings.length > 0
				? ('检测到同物理口 (' + (caps.modem_route_dev || '-') + ') 存在单线复用 VLAN 子接口：' +
					siblings.map(function (sv) {
						return sv.device + ' (VLAN ' + sv.vlan_id +
							(sv.logical_iface ? (', 接口 ' + sv.logical_iface) : '') +
							(sv.firewall_zone ? (', 防火墙区域 ' + sv.firewall_zone + (sv.rule_allowed ? ' [已放行]' : ' [未放行]')) : ', 未绑定防火墙区域') + ')';
					}).join('；') + '。单线复用（如 IPTV VLAN）场景下，光猫发往软路由的 TCP SYN 可能带 VLAN 标签副本进入 IPTV 区域被 REJECT/RST，导致回连时断时续或无数据，需在对应区域也放行 ' + (cfg.modem_host || '192.168.1.1') + ' → ' + (cfg.resolved_ingest || '软路由:9900') + '/TCP。')
				: ('回连体检未通过：请确认软路由防火墙已允许 ' + (cfg.modem_host || '192.168.1.1') + ' 访问 ' + (cfg.resolved_ingest || '软路由:9900') + '/TCP。');

			var targetZones = missingZones.length > 0 ? missingZones : allZones;
			vlanBanner = E('div', {
				'class': 'mp-note',
				style: 'margin-bottom:10px;border-left:3px solid ' + (missingZones.length > 0 || !caps.ingest_reach_ok ? '#d97706' : '#16a34a') + ';'
			}, [
				E('div', {}, sibDesc),
				caps.ingest_reach_detail ? E('div', { 'class': 'mp-mono', style: 'margin-top:4px;font-size:12px;color:#dc2626;' }, '光猫侧原始回连输出：' + caps.ingest_reach_detail) : '',
				targetZones.length > 0 ? E('div', { 'class': 'mp-row', style: 'margin-top:6px;margin-bottom:0;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						disabled: self.cfgBusy ? 'disabled' : null,
						'click': function () {
							if (self.cfgBusy) return;
							var msg = '将在 OpenWrt 防火墙（UCI）为以下区域添加精确定向放行规则并重载防火墙：\n' +
								'区域：' + targetZones.join(', ') + '\n' +
								'源 IP：' + (cfg.modem_host || '192.168.1.1') + '\n' +
								'目标：' + (cfg.resolved_ingest || '软路由:9900') + ' (TCP)\n\n' +
								'该规则仅允许光猫 IP 访问本地 9900 采集口，不对外网开放。确认写入？';
							if (!window.confirm(msg)) return;
							self.cfgBusy = true;
							self.rerenderTabBody();
							callApi('cfg_allow_ingest', { zones: targetZones }).then(function (r) {
								self.cfgBusy = false;
								if (r && r.caps) self.lastCaps = r.caps;
								if (r && r.config) self.lastConfig = r.config;
								if (r && r.ok) {
									ui.addNotification(null, E('p', '已为区域 [' + (r.zones || targetZones).join(', ') + '] 写入放行规则并重载防火墙，当前回连状态：' + (r.caps && r.caps.ingest_reach_ok ? '可达' : '仍不可达，请检查原始输出')), r.caps && r.caps.ingest_reach_ok ? 'info' : 'warning');
								} else {
									ui.addNotification(null, E('p', '写入防火墙规则失败：' + ((r && r.error) || '未知错误')), 'danger');
								}
								self.rerenderTabBody();
							}).catch(function (e) {
								self.cfgBusy = false;
								ui.addNotification(null, E('p', '请求异常：' + e.message), 'danger');
								self.rerenderTabBody();
							});
						}
					}, missingZones.length > 0 ? ('一键放行 9900/TCP (' + missingZones.join(' + ') + ')') : ('重新应用放行规则 (' + allZones.join(' + ') + ')'))
				]) : ''
			]);
		}

		var capsCard = E('div', { 'class': 'mp-card' }, [
			E('h4', {}, '光猫架构与能力兼容矩阵（只读实时体检）'),
			caps.error ? E('div', { 'class': 'mp-note', style: 'color:#dc2626;' }, '最近连接报错：' + caps.error) : '',
			E('table', { 'class': 'mp-table', style: 'margin-bottom:10px;' }, [
				E('tbody', {}, [
					E('tr', {}, [
						E('th', { style: 'width:150px;' }, '光猫型号'),
						E('td', { 'class': 'mp-mono' }, caps.model_name || '-'),
						E('th', { style: 'width:150px;' }, 'CPU 架构 / 内核'),
						E('td', { 'class': 'mp-mono' }, (caps.arch || '-') + ' / ' + (caps.kernel_ver || '-'))
					]),
					E('tr', {}, [
						E('th', {}, 'WAN 工作模式'),
						E('td', {}, badge(wanModeLabel, wanModeTone)),
						E('th', {}, '光猫 → 软路由回连'),
						E('td', {}, [
							reachBadge,
							(!vlanBanner && caps.ingest_reach_detail) ? E('div', { 'class': 'mp-mono', style: 'margin-top:4px;font-size:11px;color:#dc2626;' }, caps.ingest_reach_detail) : ''
						])
					])
				])
			]),
			vlanBanner,
			E('table', { 'class': 'mp-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, '内核 / 控制能力'),
					E('th', {}, '探测结果'),
					E('th', {}, '适用组网模式'),
					E('th', {}, '说明')
				])),
				E('tbody', {}, [
					capRow('sendcmd 1 DB 配置库', !!caps.has_sendcmd, badge('桥接 + 路由', 'ok'), '控制 WAN/桥接/VLAN/TR069/LOID、闪存保存与配置快照恢复'),
					capRow('dnscheat 内核桥接劫持', !!caps.has_dnscheat, badge('桥接 + 路由', 'ok'), '内核符号 g_DnsCheatEnable；自动按 ' + (caps.arch || 'arm64/arm') + ' 架构推送纯内存控制器，桥接 PPPoE 可真穿透验证'),
					capRow('b01odmv3 (m01-b01.ko) DPI', !!caps.has_b01_plugin, badge('抓包全支持 · 阻断仅路由', 'info'), '桥接模式支持全量 PPPoE 流量画像；路由模式下额外支持内核 HTTP 302 强跳与 AppID/端口掐流'),
					capRow('urlRedir / urlfilter 引擎', !!caps.has_urlredir, badge('仅路由模式', 'warn'), '/proc/urlRedir_enable 内核 URL 重定向开关，仅对光猫 L3 IPv4 转发流量触发'),
					capRow('ebtables dnshijack 扩展', !!caps.has_ebt_dns, badge('仅普通 IP 帧', 'warn'), '单域名桥接 DNS 伪造规则，内核不解封 0x8864 PPPoE 帧'),
					capRow('隐藏探针 msec_probe（安全猫）', !!caps.has_msec_probe, badge('安全审计', 'info'), '固件内置第二套探针，支持在「安全审计与导出」只读核查运行态与应急清空'),
					capRow('安全猫 safecat / safecatv6 ipset', !!caps.has_safecat_ipset, badge('仅路由模式', 'warn'), '内核预置 IP 黑名单集合，在「内核实验」中支持带管理网段白名单与 TTL 的实验封禁'),
					capRow('/proc/capability 硬件档案', !!caps.has_capability_proc, badge('只读巡检', 'ok'), '导出型号 vid、2.5G 口协商信息、I2C 光路总线与 MTD 分区表'),
					capRow('网页实时终端 (Telnet 代理)', !!caps.online, badge('桥接 + 路由', 'ok'), '由软路由后端直连光猫 Telnet 23 端口，零依赖光猫内置 diagterm/opmaintainv3 插件')
				])
			])
		]);

		return E('div', {}, [profilesCard, formCard, capsCard]);
	},

	// ======================== FULL 417-APP PICKER MODAL ========================
	openAppPickerModal: function () {
		var self = this;
		var ensureCatalog = function () {
			if (self.fullAppCatalog && Array.isArray(self.fullAppCatalog.items) && self.fullAppCatalog.items.length > 0) {
				return Promise.resolve(self.fullAppCatalog);
			}
			self.appPickerBusy = true;
			self.rerenderTabBody();
			return callApi('lab_app_catalog').then(function (r) {
				self.appPickerBusy = false;
				if (r && r.ok && Array.isArray(r.items)) {
					self.fullAppCatalog = r;
					return r;
				}
				ui.addNotification(null, E('p', '加载全量应用库失败: ' + ((r && r.error) || '未知错误')), 'danger');
				return null;
			}, function (err) {
				self.appPickerBusy = false;
				ui.addNotification(null, E('p', '加载全量应用库失败: ' + String(err)), 'danger');
				return null;
			});
		};

		return ensureCatalog().then(function (catData) {
			self.rerenderTabBody();
			if (!catData) return;

			var oldMask = document.getElementById('mp-app-picker-mask');
			if (oldMask && oldMask.parentNode) oldMask.parentNode.removeChild(oldMask);

			var draft = {};
			(self.labCfg.pol_app_ids || []).forEach(function (id) { draft[id] = true; });
			var query = '';
			var activeCat = '全部';
			var onlySelected = false;
			var refreshing = false;

			var mask = E('div', { id: 'mp-app-picker-mask', 'class': 'mp-modal-mask' });
			var modal = E('div', { 'class': 'mp-modal' });
			var hdrMount = E('div', {});
			var catsMount = E('div', { 'class': 'mp-modal-cats' });
			var bodyMount = E('div', { 'class': 'mp-modal-body' });
			var ftrMount = E('div', {});

			var closeModal = function () {
				document.removeEventListener('keydown', onKey);
				if (mask && mask.parentNode) mask.parentNode.removeChild(mask);
			};
			var onKey = function (ev) {
				if (ev.key === 'Escape') closeModal();
			};
			document.addEventListener('keydown', onKey);
			mask.addEventListener('click', function (ev) {
				if (ev.target === mask) closeModal();
			});

			var getSelectedIds = function () {
				return Object.keys(draft).filter(function (k) { return !!draft[k]; }).map(function (k) { return parseInt(k, 10); }).filter(function (n) { return n > 0; });
			};

			var getFilteredItems = function () {
				var items = (self.fullAppCatalog && self.fullAppCatalog.items) || [];
				var q = (query || '').trim().toLowerCase();
				return items.filter(function (it) {
					if (onlySelected && !draft[it.id]) return false;
					if (activeCat !== '全部' && it.category !== activeCat) return false;
					if (!q) return true;
					if (String(it.id).indexOf(q) >= 0) return true;
					if ((it.name || '').toLowerCase().indexOf(q) >= 0) return true;
					if ((it.category || '').toLowerCase().indexOf(q) >= 0) return true;
					if (Array.isArray(it.domains)) {
						for (var i = 0; i < it.domains.length; i++) {
							if (it.domains[i].toLowerCase().indexOf(q) >= 0) return true;
						}
					}
					return false;
				});
			};

			var renderHeader = function () {
				var meta = self.fullAppCatalog || {};
				var srcLabel = meta.source === 'modem_live'
					? ('光猫实时解密 · v' + (meta.version || '-'))
					: ('内置完整库 · v' + (meta.version || '-'));
				dom.content(hdrMount, E('div', { 'class': 'mp-modal-hdr' }, [
					E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
						E('strong', { style: 'font-size:15px;' }, '选择光猫 DPI 特征库应用（共 ' + (meta.total || 0) + ' 款）'),
						badge(srcLabel, meta.source === 'modem_live' ? 'ok' : 'info')
					]),
					E('div', { style: 'display:flex;align-items:center;gap:6px;' }, [
						E('button', {
							'class': 'cbi-button',
							style: 'padding:3px 10px;font-size:12px;',
							'disabled': refreshing ? 'disabled' : null,
							'click': function () {
								if (refreshing) return;
								refreshing = true;
								renderHeader();
								callApi('lab_app_catalog', 'refresh').then(function (r) {
									refreshing = false;
									if (r && r.ok && Array.isArray(r.items)) {
										self.fullAppCatalog = r;
										ui.addNotification(null, E('p', r.refresh_msg || ('已同步 ' + r.total + ' 款应用')), r.refresh_ok ? 'info' : 'warning');
									} else {
										ui.addNotification(null, E('p', '同步失败: ' + ((r && r.error) || '未知错误')), 'danger');
									}
									renderHeader();
									renderCats();
									renderGrid();
									renderFooter();
								}, function (err) {
									refreshing = false;
									ui.addNotification(null, E('p', '同步失败: ' + String(err)), 'danger');
									renderHeader();
								});
							}
						}, refreshing ? '解密同步中...' : '从当前光猫实时读取'),
						E('button', {
							'class': 'cbi-button',
							style: 'padding:3px 10px;font-size:13px;font-weight:700;',
							'click': closeModal
						}, '×')
					])
				]));
			};

			var renderCats = function () {
				var meta = self.fullAppCatalog || {};
				var cats = meta.categories || [];
				var selCount = getSelectedIds().length;
				var pills = [
					E('button', {
						'class': 'mp-cat-pill' + (!onlySelected && activeCat === '全部' ? ' active' : ''),
						'click': function () { onlySelected = false; activeCat = '全部'; renderCats(); renderGrid(); }
					}, '全部 (' + (meta.total || 0) + ')'),
					E('button', {
						'class': 'mp-cat-pill' + (onlySelected ? ' active' : ''),
						'click': function () { onlySelected = !onlySelected; renderCats(); renderGrid(); }
					}, '只看已选 (' + selCount + ')')
				];
				cats.forEach(function (c) {
					pills.push(E('button', {
						'class': 'mp-cat-pill' + (!onlySelected && activeCat === c.name ? ' active' : ''),
						'click': function () { onlySelected = false; activeCat = c.name; renderCats(); renderGrid(); }
					}, c.name + ' (' + c.count + ')'));
				});
				dom.content(catsMount, pills);
			};

			var renderGrid = function () {
				var list = getFilteredItems();
				if (list.length === 0) {
					dom.content(bodyMount, E('div', { style: 'text-align:center;padding:36px 12px;opacity:.65;' }, '没有匹配的应用，请更换搜索词或切换分类。'));
					return;
				}
				var cards = list.map(function (it) {
					var isSel = !!draft[it.id];
					var chk = E('input', { type: 'checkbox', style: 'margin-top:2px;pointer-events:none;' });
					chk.checked = isSel;
					var subText = '#' + it.id + ' · ' + (it.category || '') + (Array.isArray(it.domains) && it.domains.length ? (' · ' + it.domains[0]) : '');
					return E('div', {
						'class': 'mp-app-item' + (isSel ? ' selected' : ''),
						'title': it.name + ' (AppID: ' + it.id + (Array.isArray(it.domains) && it.domains.length ? (', 域名特征: ' + it.domains.join(', ')) : '') + ')',
						'click': function () {
							if (draft[it.id]) delete draft[it.id];
							else draft[it.id] = true;
							renderCats();
							renderGrid();
							renderFooter();
						}
					}, [
						chk,
						E('div', { 'class': 'mp-app-meta' }, [
							E('div', { 'class': 'mp-app-name' }, it.name),
							E('div', { 'class': 'mp-app-sub mp-mono' }, subText)
						])
					]);
				});
				dom.content(bodyMount, E('div', { 'class': 'mp-app-grid' }, cards));
			};

			var renderFooter = function () {
				var selIds = getSelectedIds();
				var visCount = getFilteredItems().length;
				dom.content(ftrMount, E('div', { 'class': 'mp-modal-ftr' }, [
					E('div', { style: 'font-size:12.5px;' }, [
						'当前筛选显示 ', E('strong', {}, String(visCount)), ' 款 · 已勾选 ',
						E('strong', { style: 'color:#2563eb;' }, String(selIds.length)), ' 款'
					]),
					E('div', { style: 'display:flex;align-items:center;gap:8px;' }, [
						E('button', { 'class': 'cbi-button', 'click': closeModal }, '取消'),
						E('button', {
							'class': 'cbi-button cbi-button-apply',
							'click': function () {
								self.labCfg.pol_app_ids = selIds;
								closeModal();
								self.rerenderTabBody();
							}
						}, '确认选择 (' + selIds.length + ')')
					])
				]));
			};

			var searchInput = E('input', {
				type: 'text',
				placeholder: '输入应用名、域名或 AppID 实时搜索（如：抖音、微信、王者、知乎、40931）...',
				style: 'flex:1 1 260px;min-height:34px;padding:6px 10px;border-radius:6px;border:1px solid rgba(100,116,139,.5);background:rgba(148,163,184,.08);color:inherit;',
				'input': function (ev) {
					query = ev.target.value;
					renderGrid();
					renderFooter();
				}
			});

			var toolbar = E('div', { 'class': 'mp-modal-bar' }, [
				E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;' }, [
					searchInput,
					E('button', {
						'class': 'cbi-button',
						style: 'padding:4px 9px;font-size:12px;',
						'click': function () {
							getFilteredItems().forEach(function (it) { draft[it.id] = true; });
							renderCats(); renderGrid(); renderFooter();
						}
					}, '全选当前筛选'),
					E('button', {
						'class': 'cbi-button',
						style: 'padding:4px 9px;font-size:12px;',
						'click': function () {
							getFilteredItems().forEach(function (it) { delete draft[it.id]; });
							renderCats(); renderGrid(); renderFooter();
						}
					}, '取消当前筛选'),
					E('button', {
						'class': 'cbi-button cbi-button-reset',
						style: 'padding:4px 9px;font-size:12px;',
						'click': function () {
							draft = {};
							renderCats(); renderGrid(); renderFooter();
						}
					}, '清空全部')
				]),
				catsMount
			]);

			modal.appendChild(hdrMount);
			modal.appendChild(toolbar);
			modal.appendChild(bodyMount);
			modal.appendChild(ftrMount);
			mask.appendChild(modal);
			document.body.appendChild(mask);

			renderHeader();
			renderCats();
			renderGrid();
			renderFooter();
			setTimeout(function () { try { searchInput.focus(); } catch (e) {} }, 30);
		});
	},

	// ======================== SHELL & POLLING ========================
	renderTabBar: function () {
		var self = this;
		var tabs = [
			{ id: 'overview', label: '总览' },
			{ id: 'wan', label: 'WAN 与桥接' },
			{ id: 'reg', label: '设备注册与 PON' },
			{ id: 'lansec', label: 'LAN 与安全' },
			{ id: 'audit', label: '安全审计与导出' },
			{ id: 'traffic', label: '流量监测' },
			{ id: 'dns', label: 'DNS 与备份' },
			{ id: 'lab', label: '内核实验' },
			{ id: 'term', label: '光猫终端' },
			{ id: 'settings', label: '连接设置' }
		];
		return E('div', { 'class': 'mp-tabs' }, tabs.map(function (tb) {
			return E('button', {
				'class': 'mp-tab' + (self.activeTab === tb.id ? ' active' : ''),
				'click': function () {
					self.activeTab = tb.id;
					self.rerenderTopBar();
					self.rerenderTabBar();
					self.rerenderTabBody();
					if (tb.id === 'audit') {
						if (!self.lastAudit && !self.auditBusy) {
							callApi('audit_host').then(function (r) {
								if (r) { self.lastAudit = r; self.rerenderTabBody(); }
							});
						}
						if (!self.lastHwProfile) {
							callApi('hw_profile').then(function (r) {
								if (r) { self.lastHwProfile = r; self.rerenderTabBody(); }
							});
						}
						if (!self.fullAppCatalog) {
							callApi('lab_app_catalog').then(function (r) {
								if (r && r.ok && Array.isArray(r.items)) { self.fullAppCatalog = r; self.rerenderTabBody(); }
							});
						}
					}
					if (tb.id === 'lab') {
						if (!self.lastUrlFilter) {
							callApi('lab_urlfilter_status').then(function (r) {
								if (r && r.ok) { self.lastUrlFilter = r; self.rerenderTabBody(); }
							});
						}
						if (!self.fullAppCatalog) {
							callApi('lab_app_catalog').then(function (r) {
								if (r && r.ok && Array.isArray(r.items)) { self.fullAppCatalog = r; self.rerenderTabBody(); }
							});
						}
					}
					if (tb.id === 'settings') {
						callApi('cfg_get').then(function (r) {
							if (r && r.ok) {
								self.lastConfig = r.config;
								self.lastCaps = r.caps;
								self.syncCfgFormFromServer(r.config);
								self.rerenderTabBody();
							}
						});
					}
				}
			}, tb.label);
		}));
	},

	rerenderTopBar: function () {
		if (!this.topBarMount) return;
		dom.content(this.topBarMount, this.renderTopBar());
	},

	rerenderTabBar: function () {
		if (!this.tabBarMount) return;
		dom.content(this.tabBarMount, this.renderTabBar());
	},

	rerenderTabBody: function () {
		if (!this.bodyMount) return;
		var ae = document.activeElement;
		if (!this.isFormTab() && ae && this.bodyMount.contains(ae) && (ae.tagName === 'INPUT' || ae.tagName === 'SELECT' || ae.tagName === 'TEXTAREA')) {
			return;
		}
		var body;
		if (this.activeTab === 'overview') body = this.renderTabOverview();
		else if (this.activeTab === 'wan') body = this.renderTabWan();
		else if (this.activeTab === 'reg') body = this.renderTabReg();
		else if (this.activeTab === 'lansec') body = this.renderTabLanSec();
		else if (this.activeTab === 'audit') body = this.renderTabAudit();
		else if (this.activeTab === 'traffic') body = this.renderTabTraffic();
		else if (this.activeTab === 'lab') body = this.renderTabLab();
		else if (this.activeTab === 'term') body = this.renderTabTerm();
		else if (this.activeTab === 'settings') body = this.renderTabSettings();
		else body = this.renderTabDns();
		dom.content(this.bodyMount, body);
	},

	render: function (initial) {
		this.injectStyles();
		if (initial && initial[0] && !initial[0].error) this.lastStatus = initial[0];
		if (initial && initial[1] && initial[1].ok) this.lastAdmin = initial[1];
		if (initial && initial[2] && Array.isArray(initial[2].events)) this.lastEvents = initial[2].events;
		if (initial && initial[3] && initial[3].ok && Array.isArray(initial[3].devices)) this.lanDevices = initial[3].devices;
		if (initial && initial[4] && initial[4].ok) {
			this.lastConfig = initial[4].config;
			this.lastCaps = initial[4].caps;
			this.syncCfgFormFromServer(initial[4].config);
		}

		// 首次安装尚未保存配置且默认凭据未能连上光猫时，自动切到「连接设置」页签引导用户填写
		var initOnline = !!(this.lastStatus && this.lastStatus.metrics && this.lastStatus.metrics.online);
		if (!initOnline && this.lastConfig && this.lastConfig.configured === false) {
			this.activeTab = 'settings';
		}

		this.topBarMount = E('div', {});
		this.tabBarMount = E('div', {});
		this.bodyMount = E('div', {});

		var root = E('div', { 'class': 'mp-wrap' }, [
			E('h2', { style: 'margin-bottom:10px;' }, '光猫控制面板'),
			this.topBarMount,
			this.tabBarMount,
			this.bodyMount
		]);

		this.rerenderTopBar();
		this.rerenderTabBar();
		this.rerenderTabBody();

		var self = this;
		poll.add(function () {
			if (self.paused) return Promise.resolve();
			return self.refreshStatusOnly(false);
		}, 3);

		return root;
	}
});
