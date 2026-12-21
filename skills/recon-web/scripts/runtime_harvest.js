// runtime_harvest.js —— Puppeteer depth 模式 runner（合法授权测试参考模板）
//
// 用途：打开目标页面 -> 等待初始化 XHR -> 采集所有 outbound 请求
//       (method/url/body 摘要/响应摘要) -> 落盘 outdir/runtime.json。
//       使用 preload.js 的 stub 让登录/权限/菜单 bootstrap 通过，但不提交任何真实凭证。
//       单页面串行执行，不并发、不重试、不绕过靶站的速率限制。
//
// 用法:
//   node runtime_harvest.js <url> <outdir> [--wait 8000] [--config /path/to/config.json]
//
// config.json 查找顺序：--config 指定路径 -> <outdir>/config.json -> ./config.json
//                      -> 脚本目录/config.json；都没有则用内置默认值。
// config.json 示例（按目标改）：
// {
//   "stubs": [
//     {"name":"login", "pattern":"/api/auth/login", "shape":"login"},
//     {"name":"menu",   "pattern":"/api/menu",       "shape":"menu"},
//     {"name":"perm",   "pattern":"/api/permission", "shape":"list"}
//   ],
//   "loginPattern": "login|signin|sso|auth",
//   "apiPrefixes": ["/api/", "/gateway/"],
//   "bodyLimit": 512,
//   "maxResponseBodies": 80
// }
//
// 安全约定（不要改）：
//   - 不接收、不保存、不重放任何真实账号/密码/Cookie/Token；
//   - login stub 返回 PLACEHOLDER_TOKEN 占位符；
//   - apiPrefixes 只用于给已发出的请求打标签，不会自动 stub 业务接口，
//     这样业务接口的真实请求与响应摘要才能被采集到。

'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_CONFIG = {
  stubs: [],
  loginPattern: 'login|signin|sso|auth',
  apiPrefixes: ['/api/', '/gateway/', '/rest/'],
  bodyLimit: 512,
  maxResponseBodies: 80,
  wait: 8000,
};

function parseArgs(argv) {
  const args = { wait: null, config: null };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--wait' && i + 1 < argv.length) {
      const n = Number(argv[++i]);
      if (!Number.isFinite(n) || n < 0) throw new Error('--wait 必须是非负毫秒数');
      args.wait = Math.floor(n);
    } else if (a === '--config' && i + 1 < argv.length) {
      args.config = argv[++i];
    } else if (a === '-h' || a === '--help') {
      args.help = true;
    } else if (a.startsWith('-')) {
      throw new Error('未知参数: ' + a);
    } else {
      positional.push(a);
    }
  }
  if (positional.length < 2) throw new Error('用法: node runtime_harvest.js <url> <outdir> [--wait 8000] [--config file]');
  args.url = positional[0];
  args.outdir = positional[1];
  return args;
}

function findConfig(cliPath, outdir) {
  const candidates = [];
  if (cliPath) candidates.push(cliPath);
  candidates.push(path.join(outdir, 'config.json'));
  candidates.push(path.join(process.cwd(), 'config.json'));
  candidates.push(path.join(__dirname, 'config.json'));
  for (const c of candidates) {
    if (c && fs.existsSync(c)) {
      try {
        const raw = JSON.parse(fs.readFileSync(c, 'utf8'));
        return { file: c, config: Object.assign({}, DEFAULT_CONFIG, raw) };
      } catch (e) {
        throw new Error('配置文件解析失败 ' + c + ': ' + e.message);
      }
    }
  }
  return { file: null, config: Object.assign({}, DEFAULT_CONFIG) };
}

function summarize(text, limit) {
  if (!text) return '';
  const s = String(text);
  return s.length > limit ? s.slice(0, limit) + '…(truncated)' : s;
}

function shapeFromName(name) {
  const n = String(name || '').toLowerCase();
  if (/login|auth|signin|sso/.test(n)) return 'login';
  if (/user|profile/.test(n)) return 'user';
  if (/menu|nav|route/.test(n)) return 'menu';
  if (/list|perm|role|resource/.test(n)) return 'list';
  if (/locale|i18n|dict|lang/.test(n)) return 'object';
  return 'object';
}

/** 把 config.json 的 stubs/loginPattern 转换成 preload.js 的注入配置 */
function buildPreloadConfig(cfg) {
  const stubs = [];
  for (const s of (cfg.stubs || [])) {
    if (!s || !s.pattern) continue;
    stubs.push({
      name: s.name || 'stub',
      pattern: s.pattern,
      shape: s.shape || shapeFromName(s.name),
    });
  }
  // loginPattern 只作为"补一条登录 stub"与请求打标签使用，不包含任何真实凭证
  if (cfg.loginPattern) {
    stubs.push({ name: 'login', pattern: cfg.loginPattern, shape: 'login' });
  }
  // 关键：业务前缀不传给 preload，避免业务接口被 stub 后拿不到真实响应摘要
  return {
    okCode: 'PLACEHOLDER_OK',
    tokenField: 'token',
    tokenValue: 'PLACEHOLDER_TOKEN',
    stubs: stubs,
    apiPrefixes: [],
  };
}

function loadPuppeteer() {
  try { return { lib: require('puppeteer'), note: 'puppeteer' }; }
  catch (e) {
    try { return { lib: require('puppeteer-core'), note: 'puppeteer-core' }; }
    catch (e2) { return { lib: null, note: '' }; }
  }
}

function classify(url, cfg) {
  const s = String(url || '');
  for (const p of (cfg.apiPrefixes || [])) {
    if (s.indexOf(p) !== -1) return 'api';
  }
  if (new RegExp(cfg.loginPattern || '', 'i').test(s)) return 'login';
  return 'other';
}

async function main() {
  let args;
  try { args = parseArgs(process.argv.slice(2)); }
  catch (e) { console.error(e.message); return 2; }
  if (args.help) { console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(0, 28).join('\n')); return 0; }

  let parsedUrl;
  try { parsedUrl = new URL(args.url); }
  catch (e) { console.error('起始 URL 非法: ' + args.url); return 2; }

  let cfgInfo;
  try { cfgInfo = findConfig(args.config, args.outdir); }
  catch (e) { console.error(e.message); return 2; }
  const cfg = cfgInfo.config;
  if (args.wait !== null) cfg.wait = args.wait;

  const pptr = loadPuppeteer();
  if (!pptr.lib) {
    console.error('缺少依赖: 请安装 puppeteer（或 puppeteer-core + PUPPETEER_EXECUTABLE_PATH）');
    console.error('示例: npm install puppeteer');
    return 1;
  }

  fs.mkdirSync(args.outdir, { recursive: true });

  const records = [];       // 按发生顺序串行追加，不并发写
  const pending = [];       // 异步读取响应摘要的 Promise，最后统一 await
  const pageErrors = [];
  const wait = Number(cfg.wait) || 0;
  const limit = Number(cfg.bodyLimit) || 512;
  let responseBodies = 0;

  let browser;
  try {
    const launchOpts = { headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] };
    if (pptr.note === 'puppeteer-core' && process.env.PUPPETEER_EXECUTABLE_PATH) {
      launchOpts.executablePath = process.env.PUPPETEER_EXECUTABLE_PATH;
    }
    browser = await pptr.lib.launch(launchOpts);
    // 只开一个页面，串行处理，不并发
    const page = await browser.newPage();
    await page.setViewport({ width: 1366, height: 768 });

    page.on('pageerror', err => pageErrors.push(String(err && err.message || err).slice(0, 300)));

    // 注入 bootstrap stub（仅 stub 登录/权限/菜单，业务请求保留真实响应）
    try {
      const preload = require(path.join(__dirname, 'preload.js'));
      const src = preload.buildPreloadSource(buildPreloadConfig(cfg));
      await page.evaluateOnNewDocument(src);
    } catch (e) {
      pageErrors.push('preload 注入失败（继续采集）: ' + e.message);
    }

    // 请求监听：只记录，不改写、不阻断
    page.on('request', req => {
      let body = '';
      try { body = summarize(req.postData() || '', limit); } catch (e) { body = ''; }
      let resourceType = '';
      try { resourceType = req.resourceType() || ''; } catch (e) { resourceType = ''; }
      const rec = {
        at: Date.now(),
        method: req.method(),
        url: req.url(),
        resourceType: resourceType,
        body: body,
        kind: classify(req.url(), cfg),
        stubbed: false,
        status: null,
        responseSummary: '',
      };
      records.push(rec);
      req.__rec = rec; // 把记录挂到请求对象上，响应事件里回填
    });

    page.on('response', res => {
      try {
        const rec = res.request() && res.request().__rec;
        if (!rec) return;
        rec.status = res.status();
        if (responseBodies >= Number(cfg.maxResponseBodies || 0)) {
          rec.responseSummary = '(skipped: 已达响应摘要上限)';
          return;
        }
        const isXhr = /(xhr|fetch)/i.test(rec.resourceType);
        if (!isXhr) { rec.responseSummary = '(skipped: 非 XHR/Fetch)'; return; }
        responseBodies += 1;
        const p = Promise.resolve()
          .then(() => res.text())
          .then(t => { rec.responseSummary = summarize(t, limit); })
          .catch(() => { rec.responseSummary = '(unreadable)'; });
        pending.push(p);
      } catch (e) { /* 单个响应失败不影响整体采集 */ }
    });

    // 打开页面：DOM 就绪即可，随后固定等待 --wait 毫秒让 XHR 完成
    try {
      await page.goto(args.url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    } catch (e) {
      pageErrors.push('goto 失败（继续采集已发生请求）: ' + e.message);
    }
    try { await page.waitForNetworkIdle({ idleTime: 500, timeout: Math.max(1000, wait) }); }
    catch (e) { /* 网络一直不空闲时靠下面的固定等待兜底 */ }
    if (wait > 0) await new Promise(r => setTimeout(r, wait));

    // 合并 preload 侧记录的 outbound（stubbed=true 的条目不会出现在真实 response 事件里）
    let windowOutbound = [];
    try {
      windowOutbound = await page.evaluate(() => (window.__OUTBOUND__ || []).slice());
    } catch (e) { pageErrors.push('读取 window.__OUTBOUND__ 失败: ' + e.message); }
    for (const wo of windowOutbound || []) {
      if (!wo || !wo.url) continue;
      records.push({
        at: wo.at || Date.now(),
        method: wo.method || 'GET',
        url: wo.url,
        resourceType: 'stub',
        body: summarize(wo.body || '', limit),
        kind: wo.kind || classify(wo.url, cfg),
        stubbed: true,
        status: 200,
        responseSummary: '(stubbed: 由 preload 返回空数据 mock)',
      });
    }

    await Promise.all(pending);
  } catch (e) {
    pageErrors.push('运行异常: ' + String(e && e.message || e).slice(0, 300));
  } finally {
    if (browser) {
      try { await browser.close(); } catch (e) { /* 关闭失败可忽略 */ }
    }
  }

  const summary = { total: records.length, byMethod: {}, api: 0, login: 0, stubbed: 0, failed: 0 };
  for (const r of records) {
    summary.byMethod[r.method] = (summary.byMethod[r.method] || 0) + 1;
    if (r.kind === 'api') summary.api += 1;
    if (r.kind === 'login') summary.login += 1;
    if (r.stubbed) summary.stubbed += 1;
    if (r.status !== null && r.status >= 400) summary.failed += 1;
  }

  const result = {
    meta: {
      url: args.url,
      outdir: path.resolve(args.outdir),
      configFile: cfgInfo.file,
      waitMs: wait,
      generatedAt: new Date().toISOString(),
      note: 'depth 层采集：responseSummary 为摘要（截断），不含完整敏感响应；未提交任何真实凭证',
    },
    configUsed: {
      loginPattern: cfg.loginPattern,
      apiPrefixes: cfg.apiPrefixes,
      stubs: (cfg.stubs || []).map(s => ({ name: s.name, pattern: s.pattern })),
    },
    summary: summary,
    pageErrors: pageErrors,
    outbound: records,
  };

  const outFile = path.join(args.outdir, 'runtime.json');
  try {
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2) + '\n', 'utf8');
  } catch (e) {
    console.error('写 runtime.json 失败: ' + e.message);
    return 1;
  }
  console.log(`完成: 采集 outbound ${records.length} 条 (api=${summary.api}, login=${summary.login}, ` +
              `stubbed=${summary.stubbed}) -> ${outFile}`);
  return 0;
}

main().then(code => process.exitCode = code).catch(err => {
  console.error('未捕获异常: ' + (err && err.stack || err));
  process.exitCode = 1;
});
