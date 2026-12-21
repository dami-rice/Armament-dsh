// preload.js —— Puppeteer evaluateOnNewDocument 注入脚本生成器（coverage 模式参考模板）
//
// 用途：拦截 bootstrap（登录/权限/菜单/字典）与业务 API，返回"结构正确但数据为空"的 mock，
//       让前端框架正常走完初始化流程并把真实请求暴露出来；仅把 outbound 请求记录到
//       window.__OUTBOUND__，不采集响应体、不提交真实凭证、不发任何网络请求。
//
// 用法（Node 侧）：
//   const { buildPreloadSource, DEFAULT_CONFIG } = require('./preload.js');
//   const cfg = { ...DEFAULT_CONFIG, okCode: 0, apiPrefixes: ['/api/'] };
//   await page.evaluateOnNewDocument(buildPreloadSource(cfg));
//   // 页面加载后：const out = await page.evaluate(() => window.__OUTBOUND__);
//
// ===================== 按目标改哪些字段（重点） =====================
// 1. okCode          —— 目标业务成功码（常见 0 / 200 / "0" / true）；占位符 PLACEHOLDER_OK。
// 2. messageField / codeField / dataField —— 目标响应包装字段名（code/msg/data 或 success/result 等）。
// 3. tokenField / tokenValue —— 登录返回的 token 字段名与占位值；禁止填真实凭证。
// 4. stubs[].pattern —— 目标 bootstrap 接口的 URL 正则字符串（登录/用户信息/菜单/权限/字典）。
// 5. stubs[].shape  —— 按目标修改 mock 数据结构：login/user/menu/list/object/paged。
// 6. apiPrefixes    —— 目标业务接口前缀；命中且未被 stubs 命中的走"通用空数据 mock"。
// 7. outLimit       —— __OUTBOUND__ 最多记录条数，防止长会话内存膨胀。
// 若目标是 GET 接口返回 JSONP / 非 JSON，请自行在 makeMock 中调整序列化方式。
// ===================================================================

'use strict';

const DEFAULT_CONFIG = {
  // 按目标改：业务成功码占位符（脚本会原样作为字符串写入响应，注意目标可能要求数字）
  okCode: 'PLACEHOLDER_OK',
  codeField: 'code',
  messageField: 'message',
  dataField: 'data',
  okMessage: 'success',

  // 按目标改：登录态字段（不要写真实 token）
  tokenField: 'token',
  tokenValue: 'PLACEHOLDER_TOKEN',

  // 按目标改：bootstrap 接口规则。pattern 为 URL 正则字符串，按声明顺序匹配（先匹配先生效）。
  stubs: [
    { name: 'login',     pattern: '/(login|auth|signin|sso)(/|\\b)', shape: 'login' },
    { name: 'logout',    pattern: '/(logout|signout)(/|\\b)',       shape: 'object' },
    { name: 'userinfo',  pattern: '/(userinfo|profile|currentUser)(/|\\b)', shape: 'user' },
    { name: 'permission',pattern: '/(permission|authority|authz|roles)(/|\\b)', shape: 'list' },
    { name: 'menu',      pattern: '/(menu|nav|routes|resources)(/|\\b)', shape: 'menu' },
    { name: 'locale',    pattern: '/(locale|i18n|lang|dict|dictionary)(/|\\b)', shape: 'object' },
  ],

  // 按目标改：通用业务接口前缀（命中即返回空数据 mock，避免误写真实业务库）
  apiPrefixes: ['/api/', '/gateway/', '/rest/'],

  // 按目标改：outbound 记录上限与 body 截断长度
  outLimit: 500,
  bodyLimit: 512,
};

/**
 * 生成注入源码字符串。
 * 注意：被序列化的函数必须自包含（不能引用外层变量），否则注入到页面后会报错。
 */
function buildPreloadSource(userConfig) {
  const cfg = Object.assign({}, DEFAULT_CONFIG, userConfig || {});
  return '(' + injected.toString() + ')(' + JSON.stringify(cfg) + ');';
}

/** 该函数会被 toString() 后注入到页面上下文，必须自包含。 */
function injected(cfg) {
  var OUT_KEY = '__OUTBOUND__';
  if (!window[OUT_KEY]) window[OUT_KEY] = [];
  var out = window[OUT_KEY];

  function safeUrl(u) {
    try { return new URL(u, location.href).href; } catch (e) { return String(u); }
  }
  function bodySummary(body) {
    if (body == null) return '';
    var s = (typeof body === 'string') ? body : JSON.stringify(body);
    if (!s) return '';
    return s.length > cfg.bodyLimit ? s.slice(0, cfg.bodyLimit) + '…(truncated)' : s;
  }
  function record(method, url, body, stubbed, kind) {
    if (out.length >= cfg.outLimit) out.shift();
    out.push({
      at: Date.now(),
      method: method,
      url: safeUrl(url),
      body: bodySummary(body),
      stubbed: !!stubbed,
      kind: kind || '',
    });
  }

  // 构造"结构正确、数据为空"的响应包装
  function makeMock(rule, url) {
    var data;
    switch (rule && rule.shape) {
      case 'login':
        var token = {};
        token[cfg.tokenField] = cfg.tokenValue;
        data = { userId: '', username: '', roles: [], permissions: [] };
        for (var k in token) data[k] = token[k];
        break;
      case 'user':
        data = { id: '', name: '', username: '', roles: [], permissions: [] };
        break;
      case 'menu':
        data = [];
        break;
      case 'list':
        data = [];
        break;
      case 'paged':
        data = { list: [], total: 0, pageNum: 1, pageSize: 10 };
        break;
      case 'object':
      default:
        // 按目标改：按方法/路径细分为 list 或 object；这里默认对象，列表接口请改 stubs 的 shape
        data = {};
        break;
    }
    // 按目标改：这里的三个字段名必须与目标前端的响应包装一致
    var resp = {};
    resp[cfg.codeField] = cfg.okCode;
    resp[cfg.messageField] = cfg.okMessage;
    resp[cfg.dataField] = data;
    return resp;
  }

  var compiled = [];
  for (var i = 0; i < cfg.stubs.length; i++) {
    var r = cfg.stubs[i];
    try { compiled.push({ rule: r, re: new RegExp(r.pattern, 'i') }); }
    catch (e) { /* 非法正则忽略，不阻断页面加载 */ }
  }
  function findStub(url) {
    var full = safeUrl(url);
    for (var i = 0; i < compiled.length; i++) {
      if (compiled[i].re.test(full) || compiled[i].re.test(url)) return compiled[i].rule;
    }
    return null;
  }
  function isBusiness(url) {
    var s = String(url);
    for (var i = 0; i < cfg.apiPrefixes.length; i++) {
      if (s.indexOf(cfg.apiPrefixes[i]) !== -1) return true;
    }
    return false;
  }

  // ---------- fetch 拦截 ----------
  var origFetch = window.fetch;
  if (typeof origFetch === 'function') {
    window.fetch = function (input, init) {
      var url = (typeof input === 'string') ? input : (input && input.url) || String(input);
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      var body = (init && init.body) || null;
      var stub = findStub(url);
      var kind = stub ? stub.name : (isBusiness(url) ? 'business' : '');
      record(method, url, body, !!(stub || kind), kind);
      if (stub || kind) {
        var rule = stub || { name: 'business', shape: /list/i.test(url) ? 'paged' : 'object' };
        var text = JSON.stringify(makeMock(rule, url));
        try {
          return Promise.resolve(new Response(text, {
            status: 200,
            headers: { 'Content-Type': 'application/json;charset=utf-8' },
          }));
        } catch (e) {
          // 极端环境无 Response 构造器时，给一个最小可用实现
          return Promise.resolve({
            ok: true, status: 200,
            headers: { get: function () { return 'application/json'; } },
            json: function () { return Promise.resolve(JSON.parse(text)); },
            text: function () { return Promise.resolve(text); },
          });
        }
      }
      return origFetch.apply(this, arguments);
    };
  }

  // ---------- XMLHttpRequest 拦截 ----------
  var OrigXHR = window.XMLHttpRequest;
  if (typeof OrigXHR === 'function') {
    function WrappedXHR() {
      var xhr = new OrigXHR();
      var _method = 'GET', _url = '', _body = null;
      var origOpen = xhr.open;
      var origSend = xhr.send;
      var self = this;

      xhr.open = function (method, url) {
        _method = String(method || 'GET').toUpperCase();
        _url = url;
        var args = Array.prototype.slice.call(arguments);
        return origOpen.apply(xhr, args);
      };
      xhr.send = function (body) {
        _body = body == null ? null : body;
        var stub = findStub(_url);
        var kind = stub ? stub.name : (isBusiness(_url) ? 'business' : '');
        record(_method, _url, _body, !!(stub || kind), kind);
        if (!stub && !kind) return origSend.apply(xhr, arguments);

        // 模拟异步响应，保持真实 XHR 的事件时序
        var rule = stub || { name: 'business', shape: /list/i.test(_url) ? 'paged' : 'object' };
        var text = JSON.stringify(makeMock(rule, _url));
        setTimeout(function () {
          try {
            Object.defineProperty(xhr, 'readyState', { value: 4, configurable: true });
            Object.defineProperty(xhr, 'status', { value: 200, configurable: true });
            Object.defineProperty(xhr, 'statusText', { value: 'OK', configurable: true });
            Object.defineProperty(xhr, 'responseText', { value: text, configurable: true });
            Object.defineProperty(xhr, 'response', { value: text, configurable: true });
            // 页面代码可能把回调挂在原生 xhr 上，也可能挂在包装对象 self 上，两处都触发
            var targets = [xhr, self];
            for (var t = 0; t < targets.length; t++) {
              var obj = targets[t];
              if (typeof obj.onreadystatechange === 'function') obj.onreadystatechange.call(obj, { target: obj });
              if (typeof obj.onload === 'function') obj.onload.call(obj, { target: obj });
              if (typeof obj.onloadend === 'function') obj.onloadend.call(obj, { target: obj });
            }
          } catch (e) { /* 浏览器限制属性覆盖时静默失败 */ }
        }, 0);
        return undefined;
      };

      // 把原生 XHR 的公开成员代理到包装对象，保证 addEventListener 等可用
      for (var key in xhr) {
        if (!(key in self) && typeof xhr[key] !== 'function') {
          try { self[key] = xhr[key]; } catch (e) { /* 只读属性跳过 */ }
        }
      }
      self.open = xhr.open;
      self.send = xhr.send;
      self.setRequestHeader = function () { return xhr.setRequestHeader.apply(xhr, arguments); };
      self.getAllResponseHeaders = function () { return xhr.getAllResponseHeaders.apply(xhr, arguments); };
      self.getResponseHeader = function () { return xhr.getResponseHeader.apply(xhr, arguments); };
      self.abort = function () { return xhr.abort.apply(xhr, arguments); };
      self.addEventListener = function () { return xhr.addEventListener.apply(xhr, arguments); };
      self.removeEventListener = function () { return xhr.removeEventListener.apply(xhr, arguments); };
      Object.defineProperty(self, 'readyState', { get: function () { return xhr.readyState; }, configurable: true });
      Object.defineProperty(self, 'status', { get: function () { return xhr.status; }, configurable: true });
      Object.defineProperty(self, 'statusText', { get: function () { return xhr.statusText; }, configurable: true });
      Object.defineProperty(self, 'responseText', { get: function () { return xhr.responseText; }, configurable: true });
      Object.defineProperty(self, 'response', { get: function () { return xhr.response; }, configurable: true });
      Object.defineProperty(self, 'withCredentials', {
        get: function () { return xhr.withCredentials; },
        set: function (v) { xhr.withCredentials = v; },
        configurable: true,
      });
    }
    WrappedXHR.prototype = OrigXHR.prototype;
    window.XMLHttpRequest = WrappedXHR;
  }

  // 暴露一个手动读取入口，方便 Recall 模式取数
  window.__getOutbound__ = function () { return out.slice(); };
}

module.exports = {
  DEFAULT_CONFIG: DEFAULT_CONFIG,
  buildPreloadSource: buildPreloadSource,
  // 预生成的默认源码，便于直接 page.evaluateOnNewDocument(PRELOAD_SOURCE)
  PRELOAD_SOURCE: buildPreloadSource(DEFAULT_CONFIG),
};
