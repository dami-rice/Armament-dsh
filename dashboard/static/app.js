/* Armament 控制台 v8.4 —— 真实数据版（/api/snapshot + /api/stream + 本地写接口）
 * 数据契约 apf-dashboard/v2（见 framework/dashboard/v2.py）。
 * 严格 textContent 渲染，不插入未转义 HTML，不展示任何 token/nonce/lease 技术字段。
 */
(function () {
  'use strict';

  var S = null;
  var TARGETS = [];
  var TARGET = '';
  var sse = null;
  var pollTimer = null;
  var sseOk = false;
  var currentWorker = null;
  var selectedBudgetIntent = null;
  var budgetExtend = 100;
  var drawerTab = 'taskbook';
  var subTab = 'findings';
  var findingStatus = 'confirmed';
  var missionDraft = null;
  var missionBase = null;
  var remindedUntil = {};
  var trashItems = [];
  var purgeState = null;

  /* ---------- 控制面访问令牌（#token= fragment 读取 → sessionStorage，绝不写 localStorage） ---------- */
  var UI_TOKEN = '';
  var UI_TOKEN_PROMPTED = false;
  var connectSeq = 0;
  (function initUiToken() {
    try {
      var rawHash = String(location.hash || '').replace(/^#/, '');
      var tokenFromHash = '';
      if (rawHash) {
        if (rawHash.indexOf('=') >= 0) {
          var hp = new URLSearchParams(rawHash);
          tokenFromHash = String(hp.get('token') || '').trim();
        } else {
          tokenFromHash = rawHash.trim();
        }
      }
      if (tokenFromHash) {
        UI_TOKEN = tokenFromHash;
        try { sessionStorage.setItem('apf.ui.token', UI_TOKEN); } catch (e1) {}
        try { history.replaceState(null, '', location.pathname + location.search); } catch (e2) {}
      } else {
        UI_TOKEN = String(sessionStorage.getItem('apf.ui.token') || '').trim();
      }
    } catch (e) {}
  })();

  function promptForTokenOnce() {
    if (UI_TOKEN_PROMPTED) return;
    UI_TOKEN_PROMPTED = true;
    try {
      var entered = window.prompt('请输入控制面访问令牌（位于启动器提示的 ui-token 文件，或通过 #token=... 打开）：');
      if (entered && entered.trim()) {
        UI_TOKEN = entered.trim();
        try { sessionStorage.setItem('apf.ui.token', UI_TOKEN); } catch (e) {}
      }
    } catch (e) {}
  }

  var SEV_CN = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示', unknown: '未知' };
  var ACTION_LABELS = {
    WAKE_PLANNER: '唤醒 Planner 派单',
    WAKE_WORKER: '唤醒 Worker 领单',
    ROTATE_PLANNER: '重签 Planner 会话',
    ROTATE_WORKER: '重签 Worker 会话',
    CREATE_PLANNER: '拉起 Planner',
    CREATE_WORKER: '拉起 Worker'
  };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function clear(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }
  function dot(state) {
    var d = el('span', 'status-dot');
    var map = { running: 'dot-green', online: 'dot-green', idle: 'dot-gray',
      expired: 'dot-red', offline: 'dot-gray', spawning: 'dot-amber',
      warning: 'dot-amber', danger: 'dot-red' };
    d.className = 'status-dot ' + (map[state] || 'dot-gray');
    return d;
  }
  function sevClass(s) {
    return 'sev ' + ({ critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium',
      low: 'sev-low', info: 'sev-info' }[s] || 'sev-info');
  }
  function toast(msg) {
    var t = $('toast');
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.classList.add('hidden'); }, 2600);
  }
  function short(v, n) { var s = String(v || ''); return s.length > n ? s.slice(0, n) + '…' : s; }
  function formatBytes(n) {
    var b = Number(n) || 0;
    if (b < 1024) return b + ' B';
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB';
    return (b / 1024 / 1024 / 1024).toFixed(1) + ' GB';
  }
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        if (document.execCommand('copy')) resolve();
        else reject(new Error('copy failed'));
      } catch (e) { reject(e); }
      finally { document.body.removeChild(ta); }
    });
  }
  function blockerCopyText(b) {
    var project = (S && S.project && S.project.name) || TARGET || '';
    var lines = [];
    lines.push('【Armament 需要处理】项目：' + project);
    lines.push('事项：' + (b.title || ''));
    if (b.detail) lines.push('原因与下一步：' + b.detail);
    lines.push('请读取该项目当前状态，推进并验证这一项；如果无法推进，请说明原因和需要我补充什么。');
    return lines.join('\n');
  }
  function normalizeScopeHost(raw) {
    var s = String(raw || '').trim();
    if (!s || /\s/.test(s)) return '';
    var hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
    var u;
    try { u = new URL(hasScheme ? s : 'https://' + s); } catch (e) { return ''; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    var host = String(u.hostname || '').toLowerCase();
    if (!host) return '';
    if (host.indexOf(':') >= 0 && host.charAt(0) !== '[') host = '[' + host + ']';
    var port = u.port || (u.protocol === 'http:' ? '80' : '443');
    // 显式写出的 URL 保留协议（要切换 http/https 时必须写 http:// 或 https://）；
    // 纯 host:port 仍返回裸写法，后端会沿用既有端点协议。
    return (hasScheme ? u.protocol + '//' : '') + host + ':' + port;
  }

  /* ---------- API ---------- */
  function apiUrl(path) {
    var sep = path.indexOf('?') >= 0 ? '&' : '?';
    return path + (TARGET ? sep + 't=' + encodeURIComponent(TARGET) : '');
  }
  function fetchJSON(url, opts) {
    var options = Object.assign({ cache: 'no-store' }, opts || {});
    var headers = Object.assign({}, options.headers || {});
    if (UI_TOKEN) headers['X-APF-Dashboard-Token'] = UI_TOKEN;
    options.headers = headers;
    return fetch(url, options).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok || data.ok === false) {
          var err = new Error((data && (data.error || data.code)) || ('HTTP ' + res.status));
          err.status = res.status;
          err.code = data && data.code;
          if (res.status === 401 || res.status === 403) {
            if (res.status === 401 && UI_TOKEN) {
              try { sessionStorage.removeItem('apf.ui.token'); } catch (e0) {}
            }
            // 仅鉴权类 403 提示重新输入 token；业务拒绝（如 SCOPE_CHANGE_NEEDS_GRANT）交由调用方处理
            var authCode = String(err.code || '');
            if (res.status === 401 || /^(AUTH_|UI_TOKEN_|BRIDGE_KEY_|HOST_|ORIGIN_|SESSION_|TOKEN_)/.test(authCode)) {
              promptForTokenOnce();
            }
          }
          throw err;
        }
        return data;
      });
    });
  }
  function postAction(path, payload) {
    var body = Object.assign({ target: TARGET }, payload || {});
    return fetchJSON('/api' + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
  }

  /* ---------- 项目选择 ---------- */
  function loadTargets() {
    return fetchJSON('/api/targets').then(function (data) {
      TARGETS = data.targets || [];
      var paths = TARGETS.map(function (it) { return it.path; });
      var q = new URLSearchParams(location.search || '').get('t');
      var saved = '';
      try { saved = localStorage.getItem('apf.dashboard.target') || ''; } catch (e) {}
      var current = null;
      for (var i = 0; i < TARGETS.length; i++) {
        if (TARGETS[i].current) { current = TARGETS[i]; break; }
      }
      if (q && paths.indexOf(q) >= 0) {
        TARGET = q;
      } else if (saved && paths.indexOf(saved) >= 0) {
        TARGET = saved;
      } else if (current) {
        TARGET = current.path;
      } else {
        TARGET = (TARGETS[0] || {}).path || '';
      }
      try {
        if (TARGET) localStorage.setItem('apf.dashboard.target', TARGET);
        else localStorage.removeItem('apf.dashboard.target');
      } catch (e) {}
      renderProjectMenu();
      updateProjectControls();
      if (!TARGET) resetEmptyProjectView();
      updateTrashCount();
    });
  }
  function updateProjectControls() {
    var btn = $('project-trash-btn');
    if (btn) btn.classList.toggle('hidden', !TARGET);
  }
  function updateTrashCount() {
    return fetchJSON('/api/trash').then(function (data) {
      var n = (data.items || []).length;
      var btn = $('trash-btn');
      if (btn) btn.textContent = n ? ('回收站 (' + n + ')') : '回收站';
      return n;
    }).catch(function () { return 0; });
  }
  function resetEmptyProjectView() {
    if (sse) { try { sse.close(); } catch (e) {} sse = null; }
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    S = null;
    $('project-name').textContent = '暂无项目';
    $('project-dot').className = 'status-dot dot-gray';
    $('campaign-pill').textContent = '没有项目';
    $('campaign-pill').className = 'status-pill pill-gray';
    $('updated-at').textContent = '';
    $('banner-title').textContent = '暂无项目';
    $('banner-detail').textContent = '请先用 Agent 初始化一个项目，或打开「回收站」恢复已删除的项目。';
    $('banner-action').classList.add('hidden');
    $('banner-action').removeAttribute('data-action');
    $('planner-dot').className = 'status-dot dot-gray';
    $('planner-state').textContent = '暂无项目';
    $('planner-meta').textContent = '';
    $('planner-last').textContent = '';
    $('role-summary').textContent = '';
    $('rotate-planner').classList.add('hidden');
    $('blocker-count').textContent = '0';
    ['worker-grid', 'goal-list', 'action-list', 'recent-findings', 'coverage-summary', 'tab-content'].forEach(function (id) {
      clear($(id));
    });
    $('action-list').appendChild(el('div', 'empty-state', '暂无需要处理的事项'));
  }
  function renderProjectMenu() {
    var menu = $('project-menu');
    clear(menu);
    TARGETS.forEach(function (it) {
      var item = el('div', 'project-menu-item' + (it.path === TARGET ? ' selected' : ''));
      item.setAttribute('role', 'option');
      item.appendChild(dot(it.path === TARGET ? 'running' : 'idle'));
      var wrap = el('span');
      var nameEl = el('b', 'project-name-editable', it.name || it.path);
      nameEl.title = '点击修改项目名称，回车确认';
      nameEl.addEventListener('click', function (ev) {
        ev.stopPropagation();
        startRenameProject(it, nameEl);
      });
      wrap.appendChild(nameEl);
      var meta = [];
      if (it.campaign_status_cn || it.status_cn) meta.push(it.campaign_status_cn || it.status_cn);
      if (it.workers_online !== undefined) meta.push((it.workers_online || 0) + ' 个 Worker 在线');
      if (it.finding_counts && it.finding_counts.confirmed) meta.push(it.finding_counts.confirmed + ' 个确认发现');
      wrap.appendChild(el('small', '', meta.join(' · ') || '项目'));
      item.appendChild(wrap);
      if (it.path === TARGET) item.appendChild(el('span', 'tick', '✓'));
      item.addEventListener('click', function (ev) {
        if (ev.target && ev.target.closest && ev.target.closest('.project-name-input')) return;
        if (TARGET === it.path) {
          $('project-menu').classList.add('hidden');
          $('project-select').setAttribute('aria-expanded', 'false');
          return;
        }
        TARGET = it.path;
        try { localStorage.setItem('apf.dashboard.target', TARGET); } catch (e) {}
        $('project-menu').classList.add('hidden');
        $('project-select').setAttribute('aria-expanded', 'false');
        renderProjectMenu();
        toast('正在切换项目…');
        reconnect();
      });
      menu.appendChild(item);
    });
    if (!TARGETS.length) menu.appendChild(el('div', 'empty-state', '没有发现项目目录'));
    menu.appendChild(el('div', 'project-menu-hint', '点击项目名称可改名，回车确认'));
  }
  function startRenameProject(it, nameEl) {
    if (!nameEl || !nameEl.parentNode) return;
    var oldName = it.name || it.path;
    var input = el('input', 'project-name-input');
    input.type = 'text';
    input.maxLength = 80;
    input.value = oldName;
    input.title = '回车确认，Esc 取消';
    input.addEventListener('click', function (ev) { ev.stopPropagation(); });
    var done = false;
    function finish(save) {
      if (done) return;
      done = true;
      var val = String(input.value || '').replace(/\s+/g, ' ').trim();
      if (!save || !val || val === oldName) { renderProjectMenu(); return; }
      input.disabled = true;
      fetchJSON('/api/project/rename', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: it.path, name: val })
      }).then(function (r) {
        toast('项目名称已更新：' + (r.name || val));
        if (TARGET === it.path) $('project-name').textContent = r.name || val;
        return loadTargets().then(function () {
          if (TARGET === it.path) refresh();
        });
      }).catch(function (e) {
        toast('改名失败：' + e.message);
        renderProjectMenu();
      });
    }
    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); ev.stopPropagation(); finish(true); }
      else if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); finish(false); }
    });
    input.addEventListener('blur', function () { finish(true); });
    nameEl.parentNode.replaceChild(input, nameEl);
    input.focus();
    try { input.select(); } catch (e) {}
  }

  /* ---------- 拉取 / SSE ---------- */
  function refresh(manual) {
    if (!TARGET) return Promise.resolve();
    var askedTarget = TARGET;
    if (manual) toast('正在刷新…');
    return fetchJSON(apiUrl('/api/snapshot')).then(function (data) {
      if (TARGET !== askedTarget) return;
      applySnapshot(data);
      if (manual) toast('快照已刷新');
    }).catch(function (err) {
      if (TARGET !== askedTarget) return;
      toast('加载失败：' + err.message);
    });
  }
  function applySnapshot(data) {
    S = data;
    renderAll();
    if (currentWorker) {
      var fresh = findWorker(currentWorker.slot);
      if (fresh) { currentWorker = fresh; renderDrawerHead(); renderDrawer(); }
    }
  }
  function findWorker(slot) {
    if (!S || !S.roles || !S.roles.workers) return null;
    for (var i = 0; i < S.roles.workers.length; i++) {
      if (S.roles.workers[i].slot === slot) return S.roles.workers[i];
    }
    return null;
  }
  function reconnect() {
    connectSeq += 1;
    var mySeq = connectSeq;
    if (sse) { try { sse.close(); } catch (e) {} sse = null; }
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (!TARGET) return;
    var targetAtConnect = TARGET;
    refresh();
    var url = apiUrl('/api/stream');
    function startPollingFallback() {
      if (mySeq !== connectSeq) return;
      if (!pollTimer) pollTimer = setInterval(function () { refresh(); }, 4000);
    }
    if (window.EventSource) {
      // EventSource 不能自定义请求头：先用 fetch 调 /api/auth/session 换 HttpOnly SameSite=Strict Cookie
      var openStream = function () {
        if (mySeq !== connectSeq || TARGET !== targetAtConnect) return;
        try {
          var es = new EventSource(url);
          sse = es;
          es.onopen = function () {
            if (TARGET !== targetAtConnect || mySeq !== connectSeq) return;
            sseOk = true;
          };
          es.onmessage = function (ev) {
            if (TARGET !== targetAtConnect || mySeq !== connectSeq) return;
            try {
              var msg = JSON.parse(ev.data);
              if (msg && msg.snapshot) applySnapshot(msg.snapshot);
              else if (msg && msg.schema === 'apf-dashboard/v2') applySnapshot(msg);
            } catch (e) {}
          };
          es.onerror = function () {
            if (TARGET !== targetAtConnect || mySeq !== connectSeq) return;
            sseOk = false;
            try { es.close(); } catch (e) {}
            if (sse === es) sse = null;
            startPollingFallback();
            if (S) renderBannerWithSSE();
          };
        } catch (e) {
          sse = null;
          startPollingFallback();
        }
      };
      fetchJSON('/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      }).then(openStream, function () { openStream(); });
      return;
    }
    startPollingFallback();
  }
  function renderBannerWithSSE() {
    if (!S || sseOk) return;
    var banner = $('status-banner');
    banner.className = 'banner banner-warning';
    $('banner-title').textContent = '实时连接已断开，正在用轮询兜底（每 4 秒）';
    $('banner-detail').textContent = S.banner && S.banner.detail ? S.banner.detail : '可点击刷新手动拉取';
    var btn = $('banner-action');
    btn.textContent = '立即刷新';
    btn.classList.remove('hidden');
  }

  /* ---------- 渲染：顶部 / 横幅 ---------- */
  function renderAll() {
    if (!S) return;
    var keepScroll = window.scrollY;
    renderTop();
    renderRoles();
    renderGoals();
    renderRight();
    renderTab();
    window.scrollTo(0, keepScroll);
  }
  function renderProjectDot() {
    var d = $('project-dot');
    if (!S.roles.planner.online) d.className = 'status-dot dot-amber';
    else d.className = 'status-dot dot-green';
  }
  function renderTop() {
    $('project-name').textContent = S.project.name;
    $('updated-at').textContent = '更新于 ' + short(S.project.updated_at, 8);
    var pill = $('campaign-pill');
    pill.textContent = S.project.campaign_status_cn || S.project.campaign_status || '未知';
    var st = String(S.project.campaign_status || '');
    pill.className = 'status-pill ' + (S.project.is_stale ? 'pill-amber' :
      (st === 'STOPPED' || st === 'DONE') ? 'pill-gray' :
      (st === 'RUNNING' ? 'pill-blue' : 'pill-amber'));
    renderProjectDot();

    if (!sseOk && pollTimer) { renderBannerWithSSE(); return; }
    var b = S.banner || {};
    var banner = $('status-banner');
    banner.className = 'banner banner-' + (b.kind || 'info');
    $('banner-title').textContent = b.title || '';
    $('banner-detail').textContent = b.detail || '';
    var btn = $('banner-action');
    if (b.primary) {
      var pcode = (b.primary_action && b.primary_action.code) || '';
      btn.textContent = ACTION_LABELS[pcode] || b.primary;
      btn.classList.remove('hidden');
      btn.setAttribute('data-action', b.primary_action ? JSON.stringify(b.primary_action) : '');
    } else {
      btn.classList.add('hidden');
      btn.removeAttribute('data-action');
    }
  }

  /* ---------- 渲染：角色区 ---------- */
  function renderRoles() {
    var p = S.roles.planner;
    $('planner-dot').className = 'status-dot ' + (p.online ? 'dot-green' : (p.state === 'spawning' ? 'dot-amber' : 'dot-red'));
    $('planner-state').textContent = p.state_cn;
    var q = p.queue || {};
    var wd = (S.roles && S.roles.watchdog) || {};
    $('planner-meta').textContent = (q.running || 0) + ' 执行中 / ' + (q.open || 0) + ' 待领取 / ' +
      (p.idle_workers || []).length + ' 空闲 Worker · 看门狗' + (wd.running ? '运行中' : '未运行') +
      ' · 状态提示：' + short(p.status_hint || '正常', 40);
    $('planner-last').textContent = '位置：' + (p.last_action || '等待首次派单');
    if ($('planner-reminder')) {
      var lr = p.last_reminder;
      if (!lr) {
        $('planner-reminder').textContent = '最近提醒：尚未提醒 Planner';
      } else {
        var lrt = '最近提醒 ' + (lr.time || '') + ' · ' + (lr.status_cn || lr.status || '已写入收件箱');
        if (lr.status === 'replied' && lr.reply_time) {
          lrt += '（' + lr.reply_time + (lr.reply_text ? ' ' + short(lr.reply_text, 42) : '') + '）';
        }
        $('planner-reminder').textContent = lrt;
      }
    }
    $('rotate-planner').classList.toggle('hidden', !p.needs_rotate);
    var v = (S.roles && S.roles.verifier) || {};
    if ($('verifier-dot')) $('verifier-dot').className = 'status-dot ' + (v.online ? 'dot-green' : (v.state === 'spawning' ? 'dot-amber' : 'dot-gray'));
    if ($('verifier-state')) $('verifier-state').textContent = v.state_cn || '未就位';
    if ($('verifier-meta')) $('verifier-meta').textContent = (v.status_hint || '在线 · 等待复核任务') +
      (v.last_activity_rel ? ' · ' + v.last_activity_rel + '活跃' : '');
    if ($('verifier-last')) {
      var va = v.recent_action && v.recent_action.text ? v.recent_action.text : '';
      $('verifier-last').textContent = va ? ('最近复核：' + va) : ('最近活动：' + (v.last_seen || '—'));
    }
    $('role-summary').textContent = (p.online ? 'Planner 在线' : 'Planner ' + p.state_cn) + ' · ' +
      (q.running || 0) + ' 执行 / ' + (p.idle_workers || []).length + ' 空闲 · Verifier ' +
      (v.online ? (v.state_cn || '在线') : (v.state_cn || '未就位'));

    var grid = $('worker-grid');
    clear(grid);
    if (!S.roles.workers.length) {
      var e = el('div', 'empty-state');
      e.appendChild(el('div', '', '暂无 Worker'));
      e.appendChild(el('div', 'small', '可在右上角「+ Worker」拉起新 Worker 子代理'));
      grid.style.gridColumn = '1 / -1';
      grid.appendChild(e);
      return;
    }
    grid.style.gridColumn = '';
    S.roles.workers.forEach(function (w) {
      var card = el('div', 'worker-card' +
        (w.state === 'idle' ? ' idle' : '') + (!w.online ? ' offline' : ''));
      var top = el('div', 'worker-top');
      top.appendChild(dot(w.online ? (w.state === 'idle' ? 'idle' : 'running') : (w.state === 'expired' ? 'expired' : 'offline')));
      top.appendChild(el('span', 'worker-slot', w.slot));
      top.appendChild(el('span', 'worker-more', '···'));
      card.appendChild(top);
      if (w.current_intent) {
        card.appendChild(el('div', 'worker-summary', w.current_intent.summary));
        var activeText = w.current_intent.last_activity_rel || w.last_activity_rel || w.last_seen || '';
        card.appendChild(el('div', 'worker-status', w.state_cn + ' · 当前任务：' + w.current_intent.test_class_cn +
          (activeText ? ' · ' + activeText + '活跃' : '')));
        var b = w.current_intent.budget || { used: 0, quota: 1 };
        var bActual = b.used_actual !== undefined ? b.used_actual : (b.used || 0);
        var bReported = b.used_reported || 0;
        var pct = Math.min(100, Math.round(bActual / Math.max(1, b.quota || 1) * 100));
        var bar = el('div', 'bar');
        var fill = el('div', 'bar-fill' + (pct >= 90 ? ' danger' : pct >= 70 ? ' warn' : ''));
        fill.style.width = pct + '%';
        bar.appendChild(fill);
        card.appendChild(bar);
        var foot = el('div', 'worker-foot');
        foot.appendChild(el('span', '', '实际 ' + bActual + ' / 配额 ' + b.quota + ' 次 · 估算 ' + bReported + '（不扣配额） · 取证 ' + (b.used_evidence || 0) + ' 次'));
        foot.appendChild(el('span', '', pct + '%'));
        card.appendChild(foot);
      } else {
        var lcAlive = !!(S.roles.leader_consumer && S.roles.leader_consumer.alive);
        card.appendChild(el('div', 'worker-idle-text', w.state === 'expired' ? '会话已失效，等待重签' :
          w.state === 'spawning' ? (lcAlive ? 'Leader 自动拉起中…' : '启动卡已生成，等待 Leader 拉起') : '正在执行：等待领取下一条意图'));
        card.appendChild(el('div', 'worker-status', w.state_cn));
        var foot2 = el('div', 'worker-foot');
        var idleAct = w.last_activity_rel || w.last_seen || '';
        if (idleAct && idleAct !== '从未') {
          foot2.appendChild(el('span', '', idleAct + '活跃 · ' + (w.online ? '等待 Planner 派单' : '未上线')));
        } else {
          foot2.appendChild(el('span', '', w.online ? '等待 Planner 派单' : (w.last_seen || '未上线')));
        }
        card.appendChild(foot2);
      }
      card.addEventListener('click', function () { openWorker(w); });
      grid.appendChild(card);
    });
  }

  /* ---------- 渲染：目标 ---------- */
  function renderGoals() {
    var list = $('goal-list');
    clear(list);
    (S.goals || []).forEach(function (g) {
      var row = el('div', 'goal-row');
      var top = el('div', 'goal-top');
      top.appendChild(dot(g.state === 'met' ? 'idle' : 'running'));
      top.appendChild(el('span', 'goal-text', g.text));
      top.appendChild(el('span', 'goal-state', g.state_cn));
      row.appendChild(top);
      var meta = [];
      if (g.linked_findings) meta.push('关联 ' + g.linked_findings + ' 条确认发现');
      if (g.running_intents) meta.push('关联执行中 ' + g.running_intents + ' 条');
      if (g.metric) meta.push('判据：' + g.metric);
      row.appendChild(el('div', 'goal-meta', meta.join(' · ') || '暂无判据'));
      list.appendChild(row);
    });
    if (!(S.goals || []).length) list.appendChild(el('div', 'empty-state', '任务合同尚未定义目标'));
  }

  /* ---------- 渲染：右列 ---------- */
  function renderRight() {
    var al = $('action-list');
    clear(al);
    var blockers = S.blockers || [];
    var alerts = S.alerts || [];
    $('blocker-count').textContent = blockers.length + alerts.length;
    alerts.forEach(function (a) {
      var c = el('div', 'action-card danger');
      c.appendChild(el('div', 'action-title', '【' + (a.code || 'ALERT') + '】' + (a.title || '')));
      c.appendChild(el('div', 'action-detail', a.detail || ''));
      al.appendChild(c);
    });
    blockers.forEach(function (b) {
      var c = el('div', 'action-card' + (b.severity === 'danger' ? ' danger' : ''));
      c.appendChild(el('div', 'action-title', b.title));
      c.appendChild(el('div', 'action-detail', b.detail));
      var actions = el('div', 'action-buttons');
      var hasActions = !!(b.actions && b.actions.length);
      if (hasActions) {
        var btn = el('button', 'btn btn-primary', b.actions[0].label || '处理');
        btn.type = 'button';
        btn.addEventListener('click', function () { runBlockerAction(b.actions[0]); });
        actions.appendChild(btn);
      } else {
        var key = String(b.id || b.title || '');
        var cooling = !!(remindedUntil[key] && remindedUntil[key] > Date.now());
        var remBtn = el('button', 'btn btn-primary', cooling ? '已提醒' : '提醒 Planner 处理');
        remBtn.type = 'button';
        remBtn.disabled = cooling;
        remBtn.title = '把这条缺口写入 Planner 收件箱；需宿主（如 WorkBuddy 巡检）唤醒 Planner 后读取';
        remBtn.addEventListener('click', function () { remindPlannerForBlocker(b); });
        actions.appendChild(remBtn);
      }
      var copyBtn = el('button', 'btn btn-small', '复制给 Agent');
      copyBtn.type = 'button';
      copyBtn.title = '复制事项、原因和参考命令，可直接粘贴给 Agent';
      copyBtn.addEventListener('click', function () {
        copyText(blockerCopyText(b)).then(function () {
          toast('已复制，可直接粘贴给 Agent');
        }).catch(function () {
          toast('复制失败，请手动复制');
        });
      });
      actions.appendChild(copyBtn);
      c.appendChild(actions);
      al.appendChild(c);
    });
    if (!blockers.length && !alerts.length) al.appendChild(el('div', 'empty-state', '暂无需要处理的事项'));

    var rf = $('recent-findings');
    clear(rf);
    (S.findings || []).slice(0, 8).forEach(function (f) {
      var row = el('div', 'finding-row');
      row.appendChild(el('span', sevClass(f.severity), f.severity_cn || SEV_CN[f.severity] || '未知'));
      row.appendChild(el('span', '', f.title));
      row.appendChild(el('span', 'finding-time', f.time));
      row.addEventListener('click', function () { openEvidence(f); });
      rf.appendChild(row);
    });
    if (!(S.findings || []).length) rf.appendChild(el('div', 'empty-state', '暂无发现'));

    var cov = S.coverage || {};
    var eps = cov.endpoints || {};
    var cls = cov['class'] || {};
    var epTotal = eps.total || 0;
    var cs = $('coverage-summary');
    clear(cs);
    var nums = el('div', 'cov-nums');
    nums.appendChild(el('span', '', '已观察 ' + (cov.observed || 0) + (epTotal ? ' / ' + epTotal : '')));
    nums.appendChild(el('span', '', '已测 ' + (cov.tested || 0)));
    nums.appendChild(el('span', '', '已验证 ' + (cov.verified || 0)));
    cs.appendChild(nums);
    var bar = el('div', 'bar');
    var fill = el('div', 'bar-fill');
    var barBase = epTotal || cov.observed || 0;
    var barNum = epTotal ? (eps.reached || cov.observed || 0) : (cov.observed || 0);
    fill.style.width = Math.min(100, Math.round(barNum / Math.max(1, barBase) * 100)) + '%';
    bar.appendChild(fill);
    cs.appendChild(bar);
    var top = (cov.top_hosts || [])[0];
    cs.appendChild(el('div', 'host-gaps', '盲区 ' + (cov.blind_spot_count || 0) + ' 处' +
      (top ? ' · ' + top.host + ' 未测 ' + top.untested : '')));
    if (!epTotal) {
      cs.appendChild(el('div', 'small muted', '侦察图为空：运行 recon.py ingest 导入侦察资料后即可显示覆盖面（离线 0 请求）。'));
    } else {
      if (!(cov.tested || 0)) {
        cs.appendChild(el('div', 'small muted', '严格口径：参数判据 ' + (eps.params_tested || 0) + '/' + (eps.params_total || 0) +
          '、测试类 ' + (cls.tested || 0) + '/' + (cls.total || 0) + '（尚无 verdicts 记录）'));
      }
      var act = cov.activity || {};
      if (act.probe_requests || act.findings_total) {
        cs.appendChild(el('div', 'small muted', '实测活动：' + (act.probe_requests || 0) + ' 次探测 · 发现 ' +
          (act.findings_total || 0) + ' 条（已确认 ' + (act.confirmed || 0) + ' / 已排除 ' +
          (act.ruled_out || 0) + ' / 待补证 ' + (act.open_proof_gap || 0) + '）'));
        var vr = act.verifier_reviews || {};
        if (vr.total) {
          cs.appendChild(el('div', 'small muted', 'Verifier 独立复核 ' + vr.total + ' 条（确认 ' +
            (vr.confirm || 0) + ' / 排除 ' + (vr.dismiss || 0) + ' / 待定 ' + (vr.inconclusive || 0) + '）'));
        }
      }
    }
  }

  function runBlockerAction(act) {
    if (!act) return;
    if (act.id === 'rotate') {
      doRotate(act.role || 'Planner');
    } else if (act.id === 'extend') {
      openBudget({ intent_id: act.intent_id, summary: '意图 ' + (act.intent_id || '') });
    } else if (act.id === 'campaign_resume') {
      doCampaignResume(act.extend_minutes || 0);
    } else if (act.id === 'campaign_extend') {
      doCampaignExtend(act.minutes || act.extend_minutes || 60);
    } else {
      doRemind();
    }
  }
  function remindPlannerForBlocker(b) {
    var key = String(b.id || b.title || '');
    var now = Date.now();
    if (remindedUntil[key] && remindedUntil[key] > now) {
      toast('刚提醒过，请稍等');
      return;
    }
    var project = (S && S.project && S.project.name) || TARGET || '';
    var lines = [];
    lines.push('【用户指定缺口】请优先评估并推进以下收口缺口：');
    lines.push('项目：' + project);
    lines.push('事项：' + (b.title || ''));
    if (b.detail) lines.push('原因与参考：' + b.detail);
    lines.push('请判断是否可转化为可领取 intent 并派单；如不属于 Planner 职责，请转交对应角色或说明需要用户处理什么。');
    postAction('/planner/remind', { message: lines.join('\n'), kind: 'remind' }).then(function (r) {
      remindedUntil[key] = Date.now() + 60000;
      toast(r.message || '已提醒 Planner 处理该缺口');
      renderRight();
      setTimeout(refresh, 600);
    }).catch(function (e) {
      toast('提醒失败：' + e.message);
    });
  }

  /* ---------- 渲染：次级 Tab ---------- */
  function renderTab() {
    var c = $('tab-content');
    clear(c);
    if (subTab === 'findings') {
      var findings = S.findings || [];
      var statusGroups = [
        { key: 'confirmed', label: '已确认', states: ['confirmed'] },
        { key: 'ruled_out', label: '已排除', states: ['ruled_out'] },
        { key: 'open_proof_gap', label: '待补证', states: ['open_proof_gap', 'pending'] }
      ];
      var sevGroups = [
        { key: 'high', label: '高危', cls: 'sev-high', levels: ['critical', 'high'] },
        { key: 'medium', label: '中危', cls: 'sev-medium', levels: ['medium'] },
        { key: 'low', label: '低危', cls: 'sev-low', levels: ['low', 'info', 'unknown'] }
      ];
      function findStatusGroup(key) {
        for (var i = 0; i < statusGroups.length; i++) {
          if (statusGroups[i].key === key) return statusGroups[i];
        }
        return statusGroups[0];
      }
      if (!statusGroups.some(function (g) { return g.key === findingStatus; })) findingStatus = 'confirmed';
      var bar = el('div', 'finding-status-bar');
      statusGroups.forEach(function (g) {
        var n = findings.filter(function (f) { return g.states.indexOf(f.state) >= 0; }).length;
        var btn = el('button', 'chip' + (findingStatus === g.key ? ' active' : ''), g.label + ' ' + n);
        btn.type = 'button';
        btn.setAttribute('aria-pressed', findingStatus === g.key ? 'true' : 'false');
        btn.addEventListener('click', function () {
          findingStatus = g.key;
          renderTab();
        });
        bar.appendChild(btn);
      });
      c.appendChild(bar);
      var activeGroup = findStatusGroup(findingStatus);
      var inStatus = findings.filter(function (f) { return activeGroup.states.indexOf(f.state) >= 0; });
      if (!inStatus.length) {
        c.appendChild(el('div', 'empty-state', '「' + activeGroup.label + '」暂无漏洞'));
        return;
      }
      sevGroups.forEach(function (sg) {
        var rows = inStatus.filter(function (f) { return sg.levels.indexOf(f.severity) >= 0; });
        var group = el('div', 'finding-sev-group');
        var head = el('div', 'finding-sev-head');
        head.appendChild(el('span', 'sev ' + sg.cls, sg.label));
        head.appendChild(el('span', 'small muted', rows.length + ' 条'));
        group.appendChild(head);
        if (!rows.length) {
          group.appendChild(el('div', 'small muted finding-sev-empty', '暂无' + sg.label + '漏洞'));
        } else {
          rows.forEach(function (f) {
            var row = el('div', 'mini-row');
            row.appendChild(el('span', sevClass(f.severity), f.severity_cn || '未知'));
            row.appendChild(el('span', 'finding-row-title', f.title));
            row.appendChild(el('span', 'small muted mono', f.time));
            row.addEventListener('click', function () { openEvidence(f); });
            group.appendChild(row);
          });
        }
        c.appendChild(group);
      });
    } else if (subTab === 'coverage') {
      var cov = S.coverage || {};
      var eps = cov.endpoints || {};
      var cls = cov['class'] || {};
      var epTotal = eps.total || 0;
      var bar = el('div', 'bar');
      var fill = el('div', 'bar-fill');
      var barBase = epTotal || cov.observed || 0;
      var barNum = epTotal ? (eps.reached || cov.observed || 0) : (cov.observed || 0);
      fill.style.width = Math.min(100, Math.round(barNum / Math.max(1, barBase) * 100)) + '%';
      bar.appendChild(fill);
      c.appendChild(bar);
      c.appendChild(el('div', 'small muted', '已观察 ' + (cov.observed || 0) +
        (epTotal ? ' / ' + epTotal : '') + ' · 已测 ' +
        (cov.tested || 0) + ' · 已验证 ' + (cov.verified || 0) + ' · 缺口 ' + (cov.blind_spot_count || 0)));
      if (!epTotal) {
        c.appendChild(el('div', 'small muted', '侦察图尚未导入：在本地运行 python framework/recon.py ingest --target <target>（离线 0 请求，不会发探测包），再刷新本页。'));
      } else {
        var extra = '严格口径：端点已到达 ' + (eps.reached || 0) + '/' + epTotal +
          ' · 参数判据 ' + (eps.params_tested || 0) + '/' + (eps.params_total || 0) +
          ' · 测试类 ' + (cls.tested || 0) + '/' + (cls.total || 0);
        if (!(cov.tested || 0)) extra += '（尚无 verdicts 记录）';
        c.appendChild(el('div', 'small muted', extra));
        var act2 = cov.activity || {};
        if (act2.probe_requests || act2.findings_total) {
          c.appendChild(el('div', 'small muted', '实测活动：' + (act2.probe_requests || 0) + ' 次探测 · 发现 ' +
            (act2.findings_total || 0) + ' 条（已确认 ' + (act2.confirmed || 0) + ' / 已排除 ' +
            (act2.ruled_out || 0) + ' / 待补证 ' + (act2.open_proof_gap || 0) + '）'));
          var vr2 = act2.verifier_reviews || {};
          if (vr2.total) {
            c.appendChild(el('div', 'small muted', 'Verifier 独立复核 ' + vr2.total + ' 条（确认 ' +
              (vr2.confirm || 0) + ' / 排除 ' + (vr2.dismiss || 0) + ' / 待定 ' + (vr2.inconclusive || 0) + '）'));
          }
          c.appendChild(el('div', 'small muted', '“已测 / 已验证”按参数级 verdicts 与 Verifier confirm 严格统计，不会把普通探测或记录发现直接算作已测。'));
        }
        var untestedClasses = cls.untested || [];
        if (untestedClasses.length) {
          c.appendChild(el('div', 'small muted', '未测测试类：' + untestedClasses.join('、')));
        }
      }
      (cov.gaps || []).slice(0, 30).forEach(function (g) {
        var item = el('div', 'gap-item');
        item.appendChild(el('div', 'gap-reason', g.reason || g.reason_code || '覆盖缺口'));
        if (g.ref) item.appendChild(el('div', 'gap-ref', '位置：' + g.ref));
        if (g.next) item.appendChild(el('div', 'small muted', '下一步：' + g.next));
        c.appendChild(item);
      });
      (cov.blind_spots || []).forEach(function (b) { c.appendChild(el('div', 'small muted', '提示：' + b)); });
    } else if (subTab === 'timeline') {
      if (!(S.timeline || []).length) { c.appendChild(el('div', 'empty-state', '暂无时间线')); return; }
      S.timeline.forEach(function (t) {
        var row = el('div', 'mini-row');
        row.appendChild(el('span', 'small muted mono', t.ts || ''));
        row.appendChild(el('span', '', t.text || ''));
        c.appendChild(row);
      });
    }
  }

  /* ---------- Worker 抽屉 ---------- */
  function openWorker(w) {
    currentWorker = w;
    drawerTab = 'taskbook';
    renderDrawerHead();
    renderDrawer();
    $('drawer-actions').classList.toggle('hidden', !w.current_intent);
    $('worker-drawer').classList.remove('hidden');
    $('backdrop').classList.remove('hidden');
    $('worker-drawer').focus();
  }
  function renderDrawerHead() {
    var w = currentWorker;
    if (!w) return;
    $('drawer-title').textContent = w.slot;
    $('drawer-state').textContent = w.state_cn;
    $('drawer-dot').className = 'status-dot ' + (w.online ? (w.state === 'idle' ? 'dot-gray' : 'dot-green') :
      (w.state === 'spawning' ? 'dot-amber' : 'dot-red'));
    $('drawer-sub').textContent = (w.online ? '在线' : '离线') + ' · ' + (w.last_activity_rel || w.last_seen || '') +
      (w.current_intent ? ' · 正在执行：' + w.current_intent.id : '');
  }
  function renderDrawer() {
    var w = currentWorker;
    if (!w) return;
    var body = $('drawer-body');
    clear(body);
    if (!w.current_intent) {
      var es = el('div', 'empty-state');
      es.appendChild(el('div', '', w.online ? '当前没有领取意图' : (w.state === 'expired' ? '会话已过期 / 进程离线' : '等待 Leader 拉起')));
      es.appendChild(el('div', 'small', w.online ? '等待 Planner 派单' : '请重签并通知 Leader 拉起'));
      var bt = el('button', 'btn btn-primary', w.online ? '提醒 Planner 补单' : '重签 ' + w.slot);
      bt.type = 'button';
      bt.addEventListener('click', function () {
        if (w.online) doRemind(); else doRotate(w.slot);
      });
      es.appendChild(bt);
      body.appendChild(es);
      return;
    }
    var it = w.current_intent;
    var sec = el('div', 'drawer-section');
    sec.appendChild(el('h3', '', '当前任务'));
    sec.appendChild(el('div', '', it.summary));
    function kv(k, v) {
      var r = el('div', 'kv');
      r.appendChild(el('span', 'k', k));
      r.appendChild(el('span', '', v === undefined || v === null || v === '' ? '—' : v));
      return r;
    }
    sec.appendChild(kv('目标', it.goal_text));
    sec.appendChild(kv('测试类', it.test_class_cn));
    sec.appendChild(kv('为什么派这条', it.why));
    sec.appendChild(kv('本轮要拿到', it.acceptance));
    sec.appendChild(kv('证伪标准', it.falsify));
    var dirs = el('div', 'chips');
    (it.directions || []).forEach(function (d) { dirs.appendChild(el('span', 'tag tag-blue', d)); });
    var dirRow = el('div', 'kv');
    dirRow.appendChild(el('span', 'k', '参考方向'));
    dirRow.appendChild(dirs);
    sec.appendChild(dirRow);
    sec.appendChild(el('div', 'small muted', '参考假设，不是死清单。'));
    var used = (it.budget && (it.budget.used_actual !== undefined ? it.budget.used_actual : it.budget.used)) || 0;
    var quota = (it.budget && it.budget.quota) || 1;
    var usedReported = (it.budget && it.budget.used_reported) || 0;
    var usedEvidence = (it.budget && it.budget.used_evidence) || 0;
    var pct = Math.min(100, Math.round(used / quota * 100));
    var bar = el('div', 'bar');
    var fill = el('div', 'bar-fill' + (pct >= 90 ? ' danger' : pct >= 70 ? ' warn' : ''));
    fill.style.width = pct + '%';
    bar.appendChild(fill);
    sec.appendChild(bar);
    sec.appendChild(el('div', 'small muted', '预算 实际 ' + used + ' / 配额 ' + quota + ' 次（' + pct + '%） · 估算对照 ' + usedReported + ' 条（不扣配额） · 取证 ' + usedEvidence + ' 次'));
    if (it.budget && it.budget.reconcile_warning) {
      sec.appendChild(el('div', 'small muted', '预算对账提示：' + it.budget.reconcile_warning));
    }
    body.appendChild(sec);

    var sec2 = el('div', 'drawer-section');
    sec2.appendChild(el('h3', '', 'Planner 下发的任务书与提示词'));
    sec2.appendChild(el('div', 'disclaimer', '这是 Planner 下发给该 Worker 的只读提示词；修改请在「编辑任务」或让 Planner 重派。提示词不含任何 token 值。'));
    var st = el('div', 'subtabs');
    ['taskbook', 'prompt'].forEach(function (key) {
      var b = el('button', 'subtab' + (drawerTab === key ? ' active' : ''), key === 'taskbook' ? '任务书' : '完整提示词');
      b.type = 'button';
      b.addEventListener('click', function () { drawerTab = key; renderDrawer(); });
      st.appendChild(b);
    });
    sec2.appendChild(st);
    if (drawerTab === 'taskbook') {
      var tb = it.taskbook || {};
      sec2.appendChild(kv('详情', tb.details));
      sec2.appendChild(kv('为什么', tb.why));
      sec2.appendChild(kv('命中判据', tb.acceptance));
      sec2.appendChild(kv('证伪标准', tb.falsify));
      var dc = el('div', 'chips');
      (tb.directions || []).forEach(function (d) { dc.appendChild(el('span', 'tag', d)); });
      var dr = el('div', 'kv'); dr.appendChild(el('span', 'k', '方向')); dr.appendChild(dc); sec2.appendChild(dr);
    } else {
      sec2.appendChild(el('div', 'prompt-box', it.rendered_prompt || '（无提示词）'));
      var copy = el('button', 'btn btn-small', '复制完整提示词');
      copy.type = 'button';
      copy.addEventListener('click', function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(it.rendered_prompt || '').then(function () { toast('已复制完整提示词'); },
            function () { toast('复制失败，请手动选择文本复制'); });
        } else { toast('当前浏览器不支持自动复制，请手动选择复制'); }
      });
      sec2.appendChild(copy);
    }
    body.appendChild(sec2);

    var sec3 = el('div', 'drawer-section');
    sec3.appendChild(el('h3', '', '执行记录'));
    if (w.recent_traces && w.recent_traces.length) {
      w.recent_traces.forEach(function (t) { sec3.appendChild(el('div', 'trace-row', t.ts + ' · ' + t.text)); });
    } else sec3.appendChild(el('div', 'small muted', '暂无执行记录'));
    body.appendChild(sec3);
  }

  /* ---------- 证据抽屉 / 覆盖度抽屉 ---------- */
  function openEvidence(f) {
    $('evidence-title').textContent = f.title;
    $('evidence-sub').textContent = f.id + ' · ' + (f.state_cn || f.state) + ' · ' + (f.severity_cn || SEV_CN[f.severity] || '未知');
    var body = $('evidence-body');
    clear(body);
    if (f.summary) {
      var sumSec = el('div', 'drawer-section');
      sumSec.appendChild(el('h3', '', '漏洞摘要'));
      var sumBox = el('div', 'small');
      sumBox.style.whiteSpace = 'pre-wrap';
      sumBox.style.lineHeight = '1.65';
      sumBox.textContent = f.summary;
      sumSec.appendChild(sumBox);
      body.appendChild(sumSec);
    }
    var metaSec = el('div', 'drawer-section');
    metaSec.appendChild(el('h3', '', '基本信息'));
    function kv(k, v) {
      var row = el('div', 'kv');
      row.appendChild(el('span', 'k', k));
      row.appendChild(el('span', '', v === undefined || v === null || v === '' ? '—' : String(v)));
      return row;
    }
    metaSec.appendChild(kv('位置', f.endpoint || '未记录端点'));
    metaSec.appendChild(kv('时间', f.time || ''));
    var clsText = [f.test_class_cn, f.category && f.category !== f.test_class_cn ? f.category : ''].filter(Boolean).join(' · ');
    if (clsText) metaSec.appendChild(kv('分类', clsText));
    if (f.cwe) metaSec.appendChild(kv('CWE', f.cwe));
    if (f.conclusion) metaSec.appendChild(kv('结论', f.conclusion));
    if (f.grade) metaSec.appendChild(kv('等级', f.grade));
    metaSec.appendChild(kv('可上报', f.reportable ? '是' : '否'));
    if (f.param) metaSec.appendChild(kv('参数', f.param));
    if (f.missing_segments && f.missing_segments.length) {
      metaSec.appendChild(kv('待补证据段', f.missing_segments.join('、')));
    }
    if (f.missing_fix) metaSec.appendChild(kv('复核建议', f.missing_fix));
    if (f.reportable_reasons && f.reportable_reasons.length) {
      metaSec.appendChild(kv('报告依据', f.reportable_reasons.join('；')));
    }
    body.appendChild(metaSec);

    var evSec = el('div', 'drawer-section');
    evSec.appendChild(el('h3', '', '证据（' + (f.evidence_count || 0) + '）'));
    (f.evidence_paths || []).forEach(function (p) { evSec.appendChild(el('div', 'trace-row mono', p)); });
    if (!(f.evidence_paths || []).length) evSec.appendChild(el('div', 'small muted', '暂无证据路径'));
    body.appendChild(evSec);
    $('evidence-drawer').classList.remove('hidden');
    $('backdrop').classList.remove('hidden');
  }
  function openCoverageDrawer() {
    var body = $('coverage-body');
    clear(body);
    var cov = S.coverage || {};
    var hosts = cov.top_hosts || [];
    if (!hosts.length) {
      try {
        var groups = {};
        (cov.gaps || []).forEach(function (g) {
          if (g && g.group && String(g.reason || '').indexOf('未测端点') === 0) {
            var host = String(g.reason).replace('未测端点 · ', '').split('（')[0];
            groups[host] = { host: host, untested: g.count || 0, samples: [g.ref || ''] };
          }
        });
        hosts = Object.keys(groups).map(function (k) { return groups[k]; });
      } catch (e) {}
    }
    hosts.forEach(function (h) {
      var item = el('div', 'gap-item');
      item.appendChild(el('div', 'gap-reason', h.host + ' · 未测 ' + h.untested));
      (h.samples || []).forEach(function (s) { if (s) item.appendChild(el('div', 'gap-ref', '位置：' + s)); });
      body.appendChild(item);
    });
    if (!hosts.length) body.appendChild(el('div', 'empty-state', '暂无覆盖缺口数据'));
    (cov.blind_spots || []).forEach(function (b) { body.appendChild(el('div', 'small muted', '提示：' + b)); });
    $('coverage-drawer').classList.remove('hidden');
    $('backdrop').classList.remove('hidden');
  }

  /* ---------- 弹窗 ---------- */
  function openWorkerModal() {
    var lc = (S && S.roles && S.roles.leader_consumer) || {};
    var note = $('worker-modal-note');
    var hint = $('worker-modal-hint');
    if (note && hint) {
      if (lc.alive) {
        note.textContent = '将新增 1 个 Worker 槽位；Leader 自动拉起守护在线，点击后会立即创建独立 Worker 子代理，hello 后自动在线。';
        hint.textContent = '自动拉起守护：' + (lc.consumer || 'leader-watch') + ' 在线（最近心跳 ' + (lc.last_seen || '刚刚') + '）。';
      } else {
        note.textContent = '将新增 1 个 Worker 槽位并生成一次性启动卡。当前未检测到 Leader 自动拉起守护在线；点击后会写入待拉起队列，等 Leader 拉起。';
        hint.textContent = '自动拉起守护离线：控制台不会假装 Worker 已在线；可先在 Leader 会话中启动拉起守护，或由 Leader 手动拉起。';
      }
    }
    $('worker-modal').classList.remove('hidden');
  }
  function openBudget(targetInfo) {
    var intent = null;
    if (targetInfo && targetInfo.intent_id) {
      (S.intents || []).forEach(function (it) {
        if (it.id === targetInfo.intent_id) intent = it;
      });
      if (!intent) intent = { id: targetInfo.intent_id, summary: targetInfo.summary || '意图 ' + targetInfo.intent_id,
        budget: { used: 0, quota: 200 } };
    } else if (targetInfo && targetInfo.current_intent) {
      intent = targetInfo.current_intent;
    } else {
      var all = (S.roles.workers || []).filter(function (w) { return w.current_intent; });
      if (all.length) intent = all[0].current_intent;
      else if ((S.intents || []).length) intent = (S.intents || [])[0];
    }
    selectedBudgetIntent = intent ? (intent.id || (intent.current_intent && intent.current_intent.id)) : null;
    var used = 0, quota = 200, usedReported = 0;
    if (intent && intent.budget) {
      used = intent.budget.used_actual !== undefined ? (intent.budget.used_actual || 0) : (intent.budget.used || 0);
      quota = intent.budget.quota || 200;
      usedReported = intent.budget.used_reported || 0;
    } else if (intent && intent.used !== undefined) {
      used = intent.used_actual !== undefined ? (intent.used_actual || 0) : (intent.used || 0);
      quota = intent.quota || 200;
      usedReported = intent.used_reported || 0;
    }
    $('budget-intent').textContent = intent ? (intent.summary || intent.id) : '（当前没有可追加预算的意图）';
    $('budget-current').textContent = '实际已用 ' + used + ' / 配额 ' + quota + ' 次' +
      (usedReported ? ' · 估算对照 ' + usedReported + ' 条（不扣配额）' : '');
    budgetExtend = 100;
    $('budget-preview').textContent = quota + 100;
    $('budget-custom').classList.add('hidden');
    $('budget-custom').value = '';
    document.querySelectorAll('#budget-modal .chip').forEach(function (c) {
      c.classList.toggle('active', c.getAttribute('data-extend') === '100');
    });
    $('budget-reason').value = '用户从控制台追加';
    $('budget-modal').classList.remove('hidden');
  }
  function openMissionModal() {
    missionBase = JSON.parse(JSON.stringify(S.mission || {}));
    missionDraft = JSON.parse(JSON.stringify(S.mission || {}));
    renderMissionEditor();
    $('mission-modal').classList.remove('hidden');
  }
  function closeModal(id) { $(id).classList.add('hidden'); }
  function closeAllModals() {
    ['budget-modal', 'worker-modal', 'mission-modal', 'confirm-modal', 'trash-modal', 'trashbin-modal', 'purge-modal'].forEach(function (id) { $(id).classList.add('hidden'); });
  }
  function closeDrawers() {
    ['worker-drawer', 'evidence-drawer', 'coverage-drawer'].forEach(function (id) { $(id).classList.add('hidden'); });
    $('backdrop').classList.add('hidden');
  }
  function renderMissionEditor() {
    $('mission-title').textContent = '编辑任务合同';
    var sub = document.querySelector('#mission-modal .modal-sub');
    if (sub) sub.textContent = (missionDraft.version ? '版本 ' + missionDraft.version : '版本 1') +
      (missionDraft.updated_at ? ' · 上次编辑 ' + missionDraft.updated_at : '');
    var goals = $('mission-goals');
    clear(goals);
    (missionDraft.goals || []).forEach(function (g, idx) {
      var row = el('div', 'mini-row');
      var tIn = el('input', 'input');
      tIn.value = g.text || '';
      tIn.addEventListener('input', function () { missionDraft.goals[idx].text = this.value; });
      var mIn = el('input', 'input');
      mIn.value = g.metric || '';
      mIn.placeholder = '量化指标（可选）';
      mIn.addEventListener('input', function () { missionDraft.goals[idx].metric = this.value; });
      var del = el('button', 'btn btn-small', '删除');
      del.type = 'button';
      del.addEventListener('click', function () { missionDraft.goals.splice(idx, 1); renderMissionEditor(); });
      row.appendChild(tIn); row.appendChild(mIn); row.appendChild(del);
      goals.appendChild(row);
    });
    var addGoalBtn = document.querySelector('#mission-modal .mission-section .link-btn');
    if (addGoalBtn) {
      addGoalBtn.textContent = '+ 新增目标';
      addGoalBtn.onclick = function () {
        missionDraft.goals = missionDraft.goals || [];
        missionDraft.goals.push({ id: '', text: '', metric: '', enabled: true });
        renderMissionEditor();
      };
    }
    function tagEditor(id, arr, placeholder, normalizer) {
      var box = $(id);
      clear(box);
      arr.forEach(function (x, idx) {
        var tag = el('span', 'tag', x + ' ');
        var xBtn = el('button', '', '×');
        xBtn.type = 'button';
        xBtn.title = '移除';
        xBtn.style.border = '0'; xBtn.style.background = 'transparent'; xBtn.style.cursor = 'pointer';
        xBtn.addEventListener('click', function () { arr.splice(idx, 1); tagEditor(id, arr, placeholder, normalizer); });
        tag.appendChild(xBtn);
        box.appendChild(tag);
      });
      var inp = el('input', 'input');
      inp.placeholder = placeholder || '输入后回车添加';
      inp.style.width = '220px';
      inp.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
          e.preventDefault();
          var raw = this.value.trim();
          var v = normalizer ? normalizer(raw) : raw;
          if (raw && normalizer && !v) {
            toast('无法识别：' + raw + '（示例：www.example.com 或 https://www.example.com）');
          } else if (v && arr.indexOf(v) < 0) {
            arr.push(v);
          }
          this.value = '';
          tagEditor(id, arr, placeholder, normalizer);
          var next = $(id).querySelector('input');
          if (next) next.focus();
        }
      });
      box.appendChild(inp);
    }
    missionDraft.scope = missionDraft.scope || {};
    missionDraft.scope.hosts = missionDraft.scope.hosts || [];
    missionDraft.scope.allow_methods = missionDraft.scope.allow_methods || [];
    missionDraft.forbidden = missionDraft.forbidden || [];
    tagEditor('mission-hosts', missionDraft.scope.hosts, 'host:port / 域名 / URL 回车添加（切协议写 http:// 或 https://）', normalizeScopeHost);
    var mbox = $('mission-methods'); clear(mbox);
    ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'].forEach(function (m) {
      var active = missionDraft.scope.allow_methods.indexOf(m) >= 0;
      var tag = el('span', 'tag' + (active ? ' tag-blue' : ''), m);
      tag.style.cursor = 'pointer';
      tag.addEventListener('click', function () {
        var i = missionDraft.scope.allow_methods.indexOf(m);
        if (i >= 0) missionDraft.scope.allow_methods.splice(i, 1);
        else missionDraft.scope.allow_methods.push(m);
        renderMissionEditor();
      });
      mbox.appendChild(tag);
    });
    tagEditor('mission-forbidden', missionDraft.forbidden, '禁止行为关键词 回车添加');
    $('mission-notes').value = missionDraft.notes || '';
    $('mission-notes').oninput = function () { missionDraft.notes = this.value; };
  }
  function computeMissionChanges() {
    var changes = [];
    var b = missionBase || {}, d = missionDraft || {};
    var bg = b.goals || [], dg = d.goals || [];
    if (bg.length !== dg.length) changes.push('目标数量：' + bg.length + ' → ' + dg.length + ' 条');
    bg.forEach(function (g, i) {
      var n = dg[i];
      if (!n) changes.push('目标删除：' + short(g.text, 30));
      else if (g.text !== n.text) changes.push('目标修改：' + short(g.text, 24) + ' → ' + short(n.text, 24));
      else if ((g.metric || '') !== (n.metric || '')) changes.push('目标判据修改：' + short(n.text, 24));
    });
    if (dg.length > bg.length) changes.push('新增目标 ' + (dg.length - bg.length) + ' 条');
    var bh = (b.scope && b.scope.hosts) || [], dh = (d.scope && d.scope.hosts) || [];
    dh.forEach(function (h) { if (bh.indexOf(h) < 0) changes.push('新增 host：' + h); });
    bh.forEach(function (h) { if (dh.indexOf(h) < 0) changes.push('移除 host：' + h); });
    var bm = (b.scope && b.scope.allow_methods) || [], dm = (d.scope && d.scope.allow_methods) || [];
    dm.forEach(function (m) { if (bm.indexOf(m) < 0) changes.push('新增允许方法：' + m); });
    bm.forEach(function (m) { if (dm.indexOf(m) < 0) changes.push('移除允许方法：' + m); });
    var bf = b.forbidden || [], df = d.forbidden || [];
    df.forEach(function (x) { if (bf.indexOf(x) < 0) changes.push('新增禁止行为：' + short(x, 30)); });
    bf.forEach(function (x) { if (df.indexOf(x) < 0) changes.push('移除禁止行为：' + short(x, 30)); });
    if ((b.notes || '') !== (d.notes || '')) changes.push('注意事项 / 证据要求已修改');
    if (!changes.length) changes.push('（没有检测到字段变更）');
    (d.goals || []).forEach(function (g) { if (!String(g.text || '').trim()) changes.push('警告：存在空目标文本，保存会被拒绝'); });
    return changes;
  }

  /* ---------- 项目管理（软删除到回收站） ---------- */
  function openProjectTrashModal() {
    if (!TARGET) { toast('当前没有选中的项目'); return; }
    var info = null;
    for (var i = 0; i < TARGETS.length; i++) {
      if (TARGETS[i].path === TARGET) { info = TARGETS[i]; break; }
    }
    $('trash-project-name').textContent = (S && S.project && S.project.name) || (info && info.name) || TARGET;
    $('trash-project-path').textContent = TARGET;
    $('trash-modal').classList.remove('hidden');
  }
  function doTrashProject() {
    if (!TARGET) { closeAllModals(); return; }
    var btn = $('trash-confirm');
    btn.disabled = true;
    var trashedPath = TARGET;
    fetchJSON('/api/project/trash', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: trashedPath })
    }).then(function (r) {
      closeAllModals();
      try { localStorage.removeItem('apf.dashboard.target'); } catch (e) {}
      toast('已移到回收站：' + (r.name || trashedPath));
      return loadTargets().then(function () {
        if (TARGET) reconnect();
        else resetEmptyProjectView();
      });
    }).catch(function (e) {
      toast('删除失败：' + e.message);
    }).then(function () { btn.disabled = false; });
  }
  function openTrashbin() {
    var body = $('trashbin-body');
    clear(body);
    body.appendChild(el('div', 'empty-state', '加载中…'));
    $('trashbin-sub').textContent = '项目被删除后保留在这里，可恢复到原路径或彻底删除';
    $('trashbin-modal').classList.remove('hidden');
    fetchJSON('/api/trash').then(function (data) {
      renderTrashbin(data.items || []);
    }).catch(function (e) {
      clear(body);
      body.appendChild(el('div', 'empty-state', '回收站加载失败：' + e.message));
    });
  }
  function renderTrashbin(items) {
    trashItems = items || [];
    var body = $('trashbin-body');
    var emptyBtn = $('trash-empty-btn');
    clear(body);
    $('trashbin-sub').textContent = '项目被删除后保留在这里，可恢复到原路径或彻底删除（' + trashItems.length + ' 项）';
    if (emptyBtn) emptyBtn.disabled = !trashItems.length;
    if (!trashItems.length) {
      body.appendChild(el('div', 'empty-state', '回收站是空的'));
      return;
    }
    trashItems.forEach(function (it) {
      var row = el('div', 'trash-row');
      var info = el('div', 'trash-info');
      info.appendChild(el('div', 'trash-name', it.name || it.path));
      info.appendChild(el('div', 'small muted', '原路径：' + (it.origin || '未知')));
      var meta = [];
      if (it.trashed_at) meta.push('删除时间：' + it.trashed_at);
      var sz = it.bytes || it.size_bytes;
      if (sz) meta.push('占用 ' + formatBytes(sz));
      info.appendChild(el('div', 'small muted', meta.join(' · ') || '回收站项目'));
      var actions = el('div', 'trash-actions');
      var btn = el('button', 'btn btn-small', '恢复');
      btn.type = 'button';
      btn.addEventListener('click', function () { restoreTrashItem(it, btn); });
      var purgeBtn = el('button', 'btn btn-small btn-danger', '彻底删除');
      purgeBtn.type = 'button';
      purgeBtn.title = '从磁盘永久删除该项目（不可恢复）';
      purgeBtn.addEventListener('click', function () { openPurgeItem(it); });
      actions.appendChild(btn);
      actions.appendChild(purgeBtn);
      row.appendChild(info);
      row.appendChild(actions);
      body.appendChild(row);
    });
  }
  function openPurgeItem(it) {
    purgeState = { mode: 'item', path: it.path, name: it.name || it.path };
    $('purge-title').textContent = '彻底删除项目';
    $('purge-note').textContent = '项目目录会从回收站和磁盘上永久删除，不进入系统回收站，删除后无法恢复。';
    $('purge-project-name').textContent = purgeState.name;
    $('purge-project-path').textContent = it.path || '';
    $('purge-confirm').textContent = '确认彻底删除';
    $('purge-modal').classList.remove('hidden');
  }
  function openEmptyTrashModal() {
    purgeState = { mode: 'empty', count: trashItems.length };
    $('purge-title').textContent = '清空回收站';
    $('purge-note').textContent = '回收站内全部项目目录都会从磁盘上永久删除，不进入系统回收站，删除后无法恢复。';
    $('purge-project-name').textContent = '回收站内全部项目（' + trashItems.length + ' 项）';
    $('purge-project-path').textContent = '仅保留审计日志，项目目录和旁路元数据都会被清理';
    $('purge-confirm').textContent = '确认清空回收站';
    $('purge-modal').classList.remove('hidden');
  }
  function doPurge() {
    var st = purgeState;
    if (!st) return;
    var btn = $('purge-confirm');
    btn.disabled = true;
    var url = st.mode === 'empty' ? '/api/trash/empty' : '/api/project/purge';
    var payload = st.mode === 'empty' ? { confirm: 'EMPTY_TRASH' } : { path: st.path };
    fetchJSON(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (r) {
      closeModal('purge-modal');
      var msg = st.mode === 'empty'
        ? ('已清空回收站：' + (r.removed || 0) + ' 项')
        : ('已彻底删除：' + (r.name || st.name || ''));
      if (r.failed && r.failed.length) msg += '，' + r.failed.length + ' 项失败';
      toast(msg);
      return fetchJSON('/api/trash').then(function (data) {
        renderTrashbin(data.items || []);
        return updateTrashCount();
      }).then(function () {
        return loadTargets();
      });
    }).catch(function (e) {
      btn.disabled = false;
      toast((st.mode === 'empty' ? '清空失败：' : '删除失败：') + e.message);
    }).then(function () {
      if (purgeState === st) purgeState = null;
      btn.disabled = false;
    });
  }
  function restoreTrashItem(it, btn) {
    btn.disabled = true;
    var before = TARGET;
    fetchJSON('/api/project/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: it.path })
    }).then(function (r) {
      toast('已恢复到：' + (r.to || it.origin || ''));
      return fetchJSON('/api/trash').then(function (data) {
        renderTrashbin(data.items || []);
        return updateTrashCount();
      }).then(function () {
        return loadTargets().then(function () {
          if (TARGET && TARGET !== before) reconnect();
        });
      });
    }).catch(function (e) {
      toast('恢复失败：' + e.message);
      btn.disabled = false;
    });
  }

  /* ---------- 动作 ---------- */
  function doRemind() {
    postAction('/planner/remind', {}).then(function (r) {
      toast(r.message || '已提醒 Planner');
      refresh();
    }).catch(function (e) { toast('操作失败：' + e.message); });
  }
  function doRotate(role) {
    postAction('/role/rotate', { role: role }).then(function (r) {
      toast(r.message || ('已重签 ' + role));
      refresh();
    }).catch(function (e) { toast('操作失败：' + e.message); });
  }
  function doPause(worker) {
    if (!worker || !worker.current_intent) { toast('该 Worker 当前没有执行中的意图'); return; }
    var iid = worker.current_intent.id;
    postAction('/intent/pause', { intent_id: iid, reason: '用户从控制台暂停' }).then(function () {
      toast('已暂停意图 ' + iid);
      refresh();
    }).catch(function (e) { toast('操作失败：' + e.message); });
  }
  function doCampaignResume(extendMinutes) {
    var ext = Math.max(0, parseInt(extendMinutes || 0, 10) || 0);
    postAction('/campaign/resume', { extend_minutes: ext }).then(function () {
      toast(ext > 0 ? ('已续期 ' + ext + ' 分钟并恢复 campaign') : '已恢复 campaign');
      refresh();
    }).catch(function (e) { toast('操作失败：' + e.message); });
  }
  function doCampaignExtend(minutes) {
    var mins = Math.max(1, parseInt(minutes || 60, 10) || 60);
    postAction('/campaign/extend', { minutes: mins }).then(function () {
      toast('已为时间盒续期 ' + mins + ' 分钟');
      refresh();
    }).catch(function (e) { toast('操作失败：' + e.message); });
  }

  /* ---------- 事件绑定 ---------- */
  function bind() {
    document.querySelectorAll('.tab').forEach(function (t) {
      t.addEventListener('click', function () {
        subTab = t.getAttribute('data-tab');
        document.querySelectorAll('.tab').forEach(function (x) { x.classList.toggle('active', x === t); });
        if (S) renderTab();
      });
    });
    $('project-select').addEventListener('click', function () {
      var m = $('project-menu');
      var hidden = m.classList.toggle('hidden');
      $('project-select').setAttribute('aria-expanded', hidden ? 'false' : 'true');
    });
    $('project-trash-btn').addEventListener('click', openProjectTrashModal);
    $('trash-btn').addEventListener('click', openTrashbin);
    $('trash-empty-btn').addEventListener('click', function () {
      if (!trashItems.length) return;
      openEmptyTrashModal();
    });
    $('purge-confirm').addEventListener('click', doPurge);
    $('trash-confirm').addEventListener('click', doTrashProject);
    $('banner-action').addEventListener('click', function () {
      var raw = $('banner-action').getAttribute('data-action');
      if (raw) {
        try {
          var act = JSON.parse(raw);
          if (act.id === 'rotate') { doRotate(act.role || 'Planner'); return; }
          if (act.id === 'remind') { doRemind(); return; }
          if (act.id === 'campaign_resume') { doCampaignResume(act.extend_minutes || 0); return; }
          if (act.id === 'campaign_extend') { doCampaignExtend(act.minutes || act.extend_minutes || 60); return; }
        } catch (e) {}
      }
      refresh(true);
    });
    $('rotate-planner').addEventListener('click', function () { doRotate('Planner'); });
    $('budget-top').addEventListener('click', function () { openBudget(null); });
    $('add-worker-top').addEventListener('click', openWorkerModal);
    $('edit-mission-top').addEventListener('click', openMissionModal);
    $('edit-mission-goal').addEventListener('click', openMissionModal);
    $('refresh-btn').addEventListener('click', function () { refresh(true); });
    $('coverage-detail').addEventListener('click', openCoverageDrawer);
    $('see-all-findings').addEventListener('click', function () {
      document.querySelector('[data-tab="findings"]').click();
      document.querySelector('[data-tab="findings"]').scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
    $('drawer-close').addEventListener('click', closeDrawers);
    $('evidence-close').addEventListener('click', closeDrawers);
    $('coverage-close').addEventListener('click', closeDrawers);
    $('backdrop').addEventListener('click', closeDrawers);

    var da = $('drawer-actions');
    if (da) {
      da.addEventListener('click', function (e) {
        var b = e.target.closest('button');
        if (!b) return;
        var act = b.getAttribute('data-action') || b.textContent.trim();
        if (!currentWorker) return;
        if (act === 'extend' || b.textContent.indexOf('预算') >= 0) {
          if (currentWorker.current_intent) openBudget(currentWorker);
          else toast('该 Worker 当前没有执行中的意图');
        } else if (act === 'pause' || b.textContent.indexOf('暂停') >= 0) {
          doPause(currentWorker);
        } else if (act === 'remind' || b.textContent.indexOf('提醒') >= 0) {
          doRemind();
        }
      });
    }

    document.querySelectorAll('#budget-modal .chip').forEach(function (c) {
      c.addEventListener('click', function () {
        document.querySelectorAll('#budget-modal .chip').forEach(function (x) { x.classList.remove('active'); });
        c.classList.add('active');
        var v = c.getAttribute('data-extend');
        budgetExtend = v === 'custom' ? 0 : parseInt(v, 10);
        $('budget-custom').classList.toggle('hidden', v !== 'custom');
        var q = 200;
        if (selectedBudgetIntent) {
          (S.roles.workers || []).forEach(function (w) {
            if (w.current_intent && w.current_intent.id === selectedBudgetIntent) q = w.current_intent.budget.quota;
          });
        }
        if (v !== 'custom') $('budget-preview').textContent = q + budgetExtend;
      });
    });
    $('budget-custom').addEventListener('input', function () {
      var v = parseInt(this.value, 10);
      budgetExtend = isNaN(v) ? 0 : v;
    });
    $('budget-confirm').addEventListener('click', function () {
      if (!selectedBudgetIntent) { toast('当前没有可追加预算的意图'); return; }
      if (budgetExtend < 100 || budgetExtend % 100 !== 0) { toast('追加数量必须为 ≥100 的 100 的整数倍'); return; }
      var reason = $('budget-reason').value.trim() || '用户从控制台追加';
      postAction('/grant/approve', {
        payload: { kind: 'budget_extend', intent_id: selectedBudgetIntent, amount: budgetExtend },
        confirm: true
      }).then(function (g) {
        var gid = g.grant_id || (g.grant && g.grant.id) || '';
        return postAction('/intent/budget', { intent_id: selectedBudgetIntent, extend: budgetExtend, reason: reason, confirm: true, grant_id: gid });
      }).then(function (r) {
        closeAllModals();
        toast('已追加 ' + budgetExtend + ' 次，新配额 ' + (r.quota !== undefined ? r.quota : '已更新'));
        refresh();
      }).catch(function (e) { toast('追加失败：' + e.message); });
    });
    $('worker-confirm').addEventListener('click', function () {
      postAction('/worker/add', { n: 1 }).then(function (r) {
        closeAllModals();
        toast(r.message || (r.auto_spawn ? '已通知 Leader 自动拉起 Worker' : '已生成启动卡，等待 Leader 拉起'));
        refresh();
      }).catch(function (e) { toast('拉起失败：' + e.message); });
    });
    $('mission-save').addEventListener('click', function () {
      missionDraft.notes = $('mission-notes').value;
      var changes = computeMissionChanges();
      var cl = $('change-list'); clear(cl);
      changes.forEach(function (c) { cl.appendChild(el('div', 'change-item', c)); });
      $('confirm-scope').checked = false;
      $('confirm-modal').classList.remove('hidden');
    });
    $('confirm-cancel').addEventListener('click', function () { closeModal('confirm-modal'); });
    $('confirm-save').addEventListener('click', function () {
      if (!$('confirm-scope').checked) { toast('请先勾选授权范围确认'); return; }
      var payload = {
        version: missionDraft.version || 1,
        goals: (missionDraft.goals || []).filter(function (g) { return String(g.text || '').trim(); }),
        hosts: (missionDraft.scope && missionDraft.scope.hosts) || [],
        allow_methods: (missionDraft.scope && missionDraft.scope.allow_methods) || [],
        forbidden: missionDraft.forbidden || [],
        notes: missionDraft.notes || ''
      };
      var scopePayload = {
        kind: 'scope_relax',
        hosts: (payload.hosts || []).slice(),
        allowed_methods: (payload.allow_methods || []).slice()
      };
      function submitMission(extra) {
        return postAction('/mission/update', Object.assign({ mission: payload, confirm: true }, extra || {}));
      }
      submitMission().catch(function (e) {
        var code = String((e && e.code) || '');
        var msg = String((e && e.message) || '');
        if (code !== 'SCOPE_CHANGE_NEEDS_GRANT' && msg.indexOf('放宽授权范围') < 0) throw e;
        // 放宽 scope：先由同源人工确认签发 Scope Grant 并取得一次性 actionRef，再重试保存
        return postAction('/grant/approve', { payload: scopePayload, confirm: true }).then(function (g) {
          var ref = (g && (g.actionRef || g.action_ref)) || '';
          if (!ref) throw new Error('Scope Grant 签发失败：未返回一次性 actionRef');
          return submitMission({
            actionRef: ref,
            payload: scopePayload,
            confirm: true,
            reason: '用户从面板确认修改授权范围（Scope Grant）'
          });
        });
      }).then(function (r) {
        closeAllModals();
        toast(r.message || '任务合同已保存');
        refresh();
      }).catch(function (e) { toast('保存失败：' + e.message); });
    });
    document.querySelectorAll('.modal-close').forEach(function (b) {
      b.addEventListener('click', closeAllModals);
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        closeDrawers(); closeAllModals(); $('project-menu').classList.add('hidden');
      }
    });
  }

  function init() {
    bind();
    loadTargets().then(function () {
      reconnect();
    }).catch(function (e) {
      toast('项目列表加载失败：' + e.message);
    });
  }
  document.addEventListener('DOMContentLoaded', init);
})();