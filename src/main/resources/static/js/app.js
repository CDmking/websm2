/* websm2 共享前端库（app.js）
 *
 * 约束（必须遵守）：
 * - 浏览器零持久化：不使用 Cookie 与任何浏览器存储 API（本地/会话存储、网页数据库、离线缓存脚本）；
 *   页面状态只放内存变量，刷新后通过 GET /api/dialog/current、GET /api/jobs/recent 重建。
 * - CSP：script-src 'self'，无内联脚本与内联事件；所有事件用 addEventListener。
 * - 安全渲染：所有来自服务端/用户的文本只用 textContent / DOM API 写入，绝不拼接 HTML 字符串。
 * - CSRF：从 <meta name="_csrf"> 取 token，写请求带 X-CSRF-TOKEN 头。
 *
 * 命名空间：window.WS
 */
window.WS = (function () {
  'use strict';

  /* ------------------------------------------------------------------ */
  /* 基础工具                                                            */
  /* ------------------------------------------------------------------ */

  function csrfToken() {
    var meta = document.querySelector('meta[name="_csrf"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  /** 创建 DOM 元素的小助手（只走 DOM API，不拼接 HTML 字符串）。 */
  function h(tag, attrs, children) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var val = attrs[key];
        if (val === null || val === undefined || val === false) return;
        if (key === 'class') {
          el.className = val;
        } else if (key === 'text') {
          el.textContent = String(val);
        } else if (key === 'dataset') {
          Object.keys(val).forEach(function (d) { el.dataset[d] = val[d]; });
        } else if (key.indexOf('on') === 0) {
          // 只允许编程式绑定，不允许 HTML 属性式事件（CSP）
          el.addEventListener(key.slice(2).toLowerCase(), val);
        } else {
          el.setAttribute(key, val === true ? '' : String(val));
        }
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach(function (child) {
        if (child === null || child === undefined) return;
        el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
      });
    }
    return el;
  }

  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function uuid() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    // 兜底：随机十六进制（不依赖任何存储）
    var bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    return Array.prototype.map.call(bytes, function (b) {
      return (b < 16 ? '0' : '') + b.toString(16);
    }).join('');
  }

  /* ------------------------------------------------------------------ */
  /* 格式化                                                              */
  /* ------------------------------------------------------------------ */

  function fmtBytes(n) {
    if (n === null || n === undefined || isNaN(n)) return '—';
    n = Number(n);
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
  }

  function fmtDateTime(iso) {
    if (!iso) return '—';
    try {
      var d = new Date(iso);
      if (isNaN(d.getTime())) return String(iso);
      var pad = function (x) { return (x < 10 ? '0' : '') + x; };
      return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
        ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    } catch (e) {
      return String(iso);
    }
  }

  function fmtSeconds(sec) {
    if (sec === null || sec === undefined || isNaN(sec)) return '—';
    sec = Math.max(0, Math.round(Number(sec)));
    if (sec < 60) return sec + ' 秒';
    var m = Math.floor(sec / 60);
    var s = sec % 60;
    if (m < 60) return m + ' 分 ' + (s > 0 ? s + ' 秒' : '');
    var hh = Math.floor(m / 60);
    return hh + ' 小时 ' + (m % 60) + ' 分';
  }

  function fmtRate(bytesPerSec) {
    if (!bytesPerSec || bytesPerSec <= 0) return '—';
    return fmtBytes(bytesPerSec) + '/秒';
  }

  function utf8Bytes(str) {
    if (window.TextEncoder) {
      return new TextEncoder().encode(str || '').length;
    }
    // 兜底估算（仅在无 TextEncoder 的环境）
    return (str || '').length;
  }

  /* ------------------------------------------------------------------ */
  /* HTTP 封装（fetch + CSRF + 统一错误结构）                            */
  /* ------------------------------------------------------------------ */

  function ApiError(status, payload) {
    this.name = 'ApiError';
    this.status = status;
    this.code = (payload && payload.code) || ('http_' + status);
    this.title = (payload && payload.title) || '请求失败';
    this.message = (payload && payload.message) || '服务器返回了错误。';
    this.cause = (payload && payload.cause) || null;
    this.next = (payload && payload.next) || [];
    this.detail = (payload && payload.detail) || null;
    this.retryable = !!(payload && payload.retryable);
    this.requestId = (payload && payload.requestId) || null;
    this.data = (payload && payload.data) || null;
  }
  ApiError.prototype.toString = function () {
    return '[' + this.code + '] ' + this.message;
  };

  /**
   * 统一请求。body 为 undefined 时不发请求体。
   * 成功：204/无 body 返回 null；否则返回解析后的 JSON。
   * 失败：抛 ApiError（携带 ErrorResponse 全部字段）。
   */
  async function api(method, path, body) {
    var opts = {
      method: method,
      credentials: 'omit', // 零 Cookie：不使用任何浏览器凭据
      headers: {}
    };
    if (method !== 'GET' && method !== 'HEAD') {
      var token = csrfToken();
      if (token) opts.headers['X-CSRF-TOKEN'] = token;
    }
    if (body !== undefined && body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    var res;
    try {
      res = await fetch(path, opts);
    } catch (networkErr) {
      throw new ApiError(0, {
        code: 'network_error',
        title: '无法连接到本机服务',
        message: '浏览器连不上本地服务。请确认应用仍在运行（页头显示“本地运行”），然后重试。',
        cause: '网络请求失败：' + (networkErr && networkErr.message ? networkErr.message : '未知原因'),
        next: ['确认应用仍在运行', '重试']
      });
    }
    if (res.status === 204) return null;
    var payload = null;
    var text = '';
    try {
      text = await res.text();
      if (text) payload = JSON.parse(text);
    } catch (e) { /* 非 JSON 响应 */ }
    if (!res.ok) {
      throw new ApiError(res.status, payload || {
        code: 'http_' + res.status,
        title: '请求失败（HTTP ' + res.status + '）',
        message: '服务器返回了错误。',
        next: ['重试', '查看帮助']
      });
    }
    return payload;
  }

  /* ------------------------------------------------------------------ */
  /* 站 banners（aria-live，站内提示，不用浏览器通知）                    */
  /* ------------------------------------------------------------------ */

  function bannerStack() {
    var stack = qs('#ws-banner-stack');
    if (!stack) {
      stack = h('div', { id: 'ws-banner-stack', class: 'ws-banner-stack' });
      document.body.appendChild(stack);
    }
    return stack;
  }

  /** 显示一条站内横幅；type: success|danger|warning|info */
  function banner(message, type, timeoutMs) {
    var stack = bannerStack();
    var cls = 'alert alert-' + (type || 'info') + ' ws-banner mb-0 py-2';
    var el = h('div', { class: cls, role: 'status' });
    el.textContent = message;
    stack.appendChild(el);
    var timer = setTimeout(function () { removeBanner(el); }, timeoutMs || 5000);
    el.addEventListener('click', function () { clearTimeout(timer); removeBanner(el); });
    return el;
  }

  function removeBanner(el) {
    if (el && el.parentNode) el.parentNode.removeChild(el);
  }

  /** 写入页面级 aria-live 区域（进度/错误播报）。 */
  function announce(message) {
    var region = qs('#ws-live-region');
    if (region) region.textContent = message || '';
  }

  /* ------------------------------------------------------------------ */
  /* 复制                                                                */
  /* ------------------------------------------------------------------ */

  async function copyText(text) {
    var value = String(text === null || text === undefined ? '' : text);
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch (e) { /*  fall through */ }
    // 兜底：临时 textarea + execCommand
    try {
      var ta = h('textarea', { style: 'position:fixed;left:-9999px;top:0;' });
      ta.value = value;
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e2) {
      return false;
    }
  }

  async function copyWithFeedback(text, okMessage) {
    var ok = await copyText(text);
    if (ok) {
      banner(okMessage || '已复制到剪贴板', 'success', 3000);
    } else {
      banner('复制失败，请手动选择文本复制。', 'warning', 5000);
    }
    return ok;
  }

  /* ------------------------------------------------------------------ */
  /* 确认弹窗（Bootstrap Modal；内容全部用 textContent 写入）             */
  /* ------------------------------------------------------------------ */

  var confirmModalInstance = null;

  function ensureConfirmModal() {
    var modalEl = qs('#ws-confirm-modal');
    if (!modalEl) return null;
    if (!confirmModalInstance && window.bootstrap && window.bootstrap.Modal) {
      confirmModalInstance = new window.bootstrap.Modal(modalEl);
    }
    return modalEl;
  }

  /**
   * 通用确认弹窗。
   * opts: { title, lines:[String], confirmLabel, cancelLabel, danger, requireCheckbox:{label}, onConfirm }
   * onConfirm 返回 Promise；确认后关闭弹窗并执行。
   */
  function confirmAction(opts) {
    var modalEl = ensureConfirmModal();
    if (!modalEl) {
      // 无 Modal 时退化为 window.confirm（仅兜底）
      if (window.confirm((opts.title || '') + '\n' + (opts.lines || []).join('\n'))) {
        Promise.resolve().then(opts.onConfirm);
      }
      return;
    }
    var titleEl = qs('#ws-confirm-title', modalEl);
    var bodyEl = qs('#ws-confirm-body', modalEl);
    var confirmBtn = qs('#ws-confirm-ok', modalEl);
    var cancelBtn = qs('#ws-confirm-cancel', modalEl);
    var checkboxWrap = qs('#ws-confirm-checkbox-wrap', modalEl);
    var checkbox = qs('#ws-confirm-checkbox', modalEl);

    titleEl.textContent = opts.title || '请确认';
    bodyEl.textContent = '';
    (opts.lines || []).forEach(function (line) {
      bodyEl.appendChild(h('p', { class: 'mb-2', text: line }));
    });

    // 先克隆替换按钮，清掉上一轮绑定的监听；此后状态与事件一律操作新节点。
    // 必须在设置 disabled 之前克隆：否则新按钮会继承 disabled，
    // 复选框监听也会绑到已脱离文档的旧按钮上（确认按钮永远无法启用）。
    var newConfirm = confirmBtn.cloneNode(true);
    confirmBtn.parentNode.replaceChild(newConfirm, confirmBtn);
    var newCancel = cancelBtn.cloneNode(true);
    cancelBtn.parentNode.replaceChild(newCancel, cancelBtn);

    newConfirm.textContent = opts.confirmLabel || '确认';
    newConfirm.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
    newCancel.textContent = opts.cancelLabel || '取消';

    if (opts.requireCheckbox) {
      checkboxWrap.hidden = false;
      var existingLabel = qs('#ws-confirm-checkbox-label', modalEl);
      if (existingLabel) {
        existingLabel.textContent = opts.requireCheckbox.label;
      } else {
        checkboxWrap.appendChild(
          h('label', { class: 'form-check-label', for: 'ws-confirm-checkbox', text: opts.requireCheckbox.label })
        );
      }
      // 克隆复选框，避免重复绑定 change 监听
      var freshCheckbox = checkbox.cloneNode(true);
      checkbox.parentNode.replaceChild(freshCheckbox, checkbox);
      freshCheckbox.checked = false;
      freshCheckbox.disabled = false;
      newConfirm.disabled = true;
      freshCheckbox.addEventListener('change', function () {
        newConfirm.disabled = !freshCheckbox.checked;
      });
    } else {
      checkboxWrap.hidden = true;
      newConfirm.disabled = false;
    }

    newConfirm.addEventListener('click', function () {
      if (confirmModalInstance) confirmModalInstance.hide();
      Promise.resolve().then(opts.onConfirm).catch(function (err) {
        banner(err && err.message ? err.message : '操作失败。', 'danger', 6000);
      });
    });
    newCancel.addEventListener('click', function () {
      if (confirmModalInstance) confirmModalInstance.hide();
    });

    if (confirmModalInstance) confirmModalInstance.show();
  }

  /* ------------------------------------------------------------------ */
  /* 错误卡渲染（三个问题：发生了什么 / 为什么 / 下一步）                 */
  /* ------------------------------------------------------------------ */

  /**
   * 在容器内渲染错误卡。
   * err: ApiError 或 {code,title,message,cause,next,detail,requestId}
   * actions: [{label, className, onClick}] 可选动作按钮
   */
  function renderError(container, err, actions) {
    container.textContent = '';
    var code = err.code || 'unknown';
    var title = err.title || '操作失败';
    var message = err.message || '发生了未预期的错误。';

    var card = h('div', { class: 'ws-card ws-result-error p-3', role: 'alert' });
    card.appendChild(h('h3', { class: 'h6 text-danger mb-2', text: title }));
    card.appendChild(h('p', { class: 'mb-1', text: message }));
    if (err.cause) {
      card.appendChild(h('p', { class: 'ws-muted-note mb-2', text: '原因：' + err.cause }));
    }
    if (err.next && err.next.length) {
      var ul = h('ul', { class: 'ws-error-next ps-3 mb-2', 'aria-label': '下一步' });
      err.next.forEach(function (step) { ul.appendChild(h('li', { text: step })); });
      card.appendChild(h('p', { class: 'mb-1 fw-semibold', text: '下一步：' }));
      card.appendChild(ul);
    }
    if (actions && actions.length) {
      var row = h('div', { class: 'd-flex flex-wrap gap-2 mt-2' });
      actions.forEach(function (action) {
        var btn = h('button', {
          type: 'button',
          class: 'btn btn-sm ' + (action.className || 'btn-outline-secondary'),
          text: action.label
        });
        btn.addEventListener('click', action.onClick);
        row.appendChild(btn);
      });
      card.appendChild(row);
    }
    if (err.detail || err.requestId || code) {
      var details = h('details', { class: 'ws-tech-details mt-2' });
      details.appendChild(h('summary', { text: '技术详情（供排查使用）' }));
      var body = h('div', { class: 'mt-2' });
      if (code) body.appendChild(h('p', { class: 'ws-mono ws-muted-note mb-1', text: '错误码：' + code }));
      if (err.detail) body.appendChild(h('p', { class: 'ws-mono ws-muted-note mb-1', text: String(err.detail) }));
      if (err.requestId) body.appendChild(h('p', { class: 'ws-mono ws-muted-note mb-0', text: '请求 ID：' + err.requestId }));
      details.appendChild(body);
      card.appendChild(details);
    }
    container.appendChild(card);
  }

  /* ------------------------------------------------------------------ */
  /* Explorer 对话框：打开 + 轮询                                         */
  /* ------------------------------------------------------------------ */

  var DIALOG_POLL_MS = 500;

  /** 打开一个原生对话框，返回 dialogId（202）。 */
  async function openDialog(purpose, extra) {
    var body = Object.assign({ purpose: purpose }, extra || {});
    var res = await api('POST', '/api/dialog/open', body);
    if (!res || !res.dialogId) {
      throw new ApiError(500, { code: 'dialog_error', title: '对话框打开失败', message: '服务端没有返回 dialogId。' });
    }
    return res.dialogId;
  }

  async function openSaveDialog(purpose, suggestedName, defaultExtension) {
    var res = await api('POST', '/api/dialog/save', {
      purpose: purpose,
      suggestedName: suggestedName,
      defaultExtension: defaultExtension
    });
    if (!res || !res.dialogId) {
      throw new ApiError(500, { code: 'dialog_error', title: '保存对话框打开失败', message: '服务端没有返回 dialogId。' });
    }
    return res.dialogId;
  }

  /**
   * 轮询对话框状态直到终态。
   * onTick(info)：每次拿到新状态时回调（用于显示“正在打开…”/“已弹出…”）。
   * 返回最终 DialogInfo；CANCELLED/ERROR/EXPIRED/CONSUMED 也会 resolve（由调用方判断 state）。
   */
  function pollDialog(dialogId, onTick, maxWaitMs) {
    var started = Date.now();
    var maxWait = maxWaitMs || 30 * 60 * 1000; // 与服务端 TTL 一致
    return new Promise(function (resolve, reject) {
      var timer = null;
      var finished = false;

      function finish(info) {
        if (finished) return;
        finished = true;
        if (timer) clearInterval(timer);
        resolve(info);
      }

      timer = setInterval(async function () {
        if (Date.now() - started > maxWait) {
          finish({ state: 'EXPIRED', dialogId: dialogId });
          return;
        }
        try {
          var info = await api('GET', '/api/dialog/' + encodeURIComponent(dialogId));
          if (onTick) onTick(info);
          if (info && ['SELECTED', 'CANCELLED', 'ERROR', 'EXPIRED', 'CONSUMED'].indexOf(info.state) >= 0) {
            finish(info);
          }
        } catch (err) {
          if (err && err.status === 410) {
            finish({ state: 'EXPIRED', dialogId: dialogId });
          } else {
            finish({ state: 'ERROR', dialogId: dialogId, error: err && err.message });
          }
        }
      }, DIALOG_POLL_MS);
    });
  }

  /** 取消一个对话框（尽力关闭原生窗口）。 */
  async function cancelDialog(dialogId) {
    try {
      await api('POST', '/api/dialog/' + encodeURIComponent(dialogId) + '/cancel', {});
      return true;
    } catch (e) {
      return false;
    }
  }

  /* ------------------------------------------------------------------ */
  /* 任务阶段文案                                                        */
  /* ------------------------------------------------------------------ */

  var PHASE_LABELS = {
    QUEUED: '排队中…',
    READ: '读取输入…',
    VERIFY: '第 1 遍：验签',
    ENCRYPT: '加密中…',
    DECRYPT: '第 2 遍：解密',
    WRITE: '写入输出…',
    MOVE: '收尾（完成写入）…',
    DONE: '完成'
  };

  function phaseLabel(job, phase) {
    var p = phase || (job && job.phase) || '';
    if (job && job.kind === 'FILE_DECRYPT' && p === 'DECRYPT') return '第 2 遍：解密';
    if (job && job.kind === 'FILE_DECRYPT' && p === 'VERIFY') return '第 1 遍：验签';
    return PHASE_LABELS[p] || p || '处理中…';
  }

  /* ------------------------------------------------------------------ */
  /* 页头：密钥库状态 / 身份 / 锁定 / 退出 / 自动锁定提示                  */
  /* ------------------------------------------------------------------ */

  var vaultStatusCache = null;
  var statusTimer = null;

  function vaultStateLabel(state) {
    switch (state) {
      case 'UNLOCKED': return '密钥库已解锁';
      case 'LOCKED': return '密钥库已锁定';
      case 'UNINITIALIZED': return '密钥库尚未初始化';
      default: return '密钥库状态异常';
    }
  }

  async function refreshVaultStatus() {
    try {
      var status = await api('GET', '/api/vault/status');
      vaultStatusCache = status;
      var badge = qs('#ws-vault-badge');
      if (badge) {
        badge.textContent = vaultStateLabel(status.sessionState);
        badge.dataset.state = status.sessionState === 'UNLOCKED' ? 'UNLOCKED'
          : (status.sessionState === 'LOCKED' ? 'LOCKED'
            : (status.sessionState === 'UNINITIALIZED' ? 'UNINITIALIZED' : 'ERROR'));
        var titleBits = [];
        if (status.keyringLabel) titleBits.push('密钥库：' + status.keyringLabel);
        if (typeof status.recordCount === 'number') titleBits.push('条目数：' + status.recordCount);
        if (status.sessionState === 'UNLOCKED' && status.autoLockRemainingSeconds) {
          titleBits.push('自动锁定剩余约 ' + fmtSeconds(status.autoLockRemainingSeconds));
        }
        if (titleBits.length) badge.title = titleBits.join('；');
      }
      // 自动锁定倒计时提示（剩余 ≤ 90 秒时提醒可延长）
      var note = qs('#ws-autolock-note');
      var wrap = qs('#ws-autolock-wrap') || note;
      if (wrap) {
        if (status.sessionState === 'UNLOCKED' &&
            typeof status.autoLockRemainingSeconds === 'number' &&
            status.autoLockRemainingSeconds > 0 &&
            status.autoLockRemainingSeconds <= 90) {
          if (note) note.textContent = '会话将在约 ' + status.autoLockRemainingSeconds + ' 秒后自动锁定，可点击下方按钮延长。';
          wrap.hidden = false;
          var extendBtn = qs('#ws-autolock-extend');
          if (extendBtn && !extendBtn.dataset.bound) {
            extendBtn.dataset.bound = '1';
            extendBtn.addEventListener('click', async function () {
              try {
                var minutes = Math.round((status.autoLockSeconds || 900) / 60);
                await api('POST', '/api/vault/auto-lock', { minutes: minutes });
                banner('已延长会话（保持当前时长 ' + minutes + ' 分钟）。', 'success', 3000);
                await refreshVaultStatus();
              } catch (e) {
                banner(e.message || '延长失败。', 'danger', 5000);
              }
            });
          }
        } else {
          wrap.hidden = true;
        }
      }
      return status;
    } catch (e) {
      var badge2 = qs('#ws-vault-badge');
      if (badge2) {
        badge2.textContent = '无法读取密钥库状态';
        badge2.dataset.state = 'ERROR';
      }
      return null;
    }
  }

  /** 用“我的密钥”别名更新页头身份徽章。 */
  async function refreshIdentity() {
    var el = qs('#ws-identity');
    if (!el) return;
    if (!vaultStatusCache || vaultStatusCache.sessionState !== 'UNLOCKED') {
      el.textContent = '身份：—';
      el.title = '解锁密钥库后显示当前身份';
      return;
    }
    try {
      var res = await api('GET', '/api/keys');
      var items = (res && res.items) || [];
      var own = items.filter(function (k) { return k.trust === 'OWN' && k.hasPrivateKey; });
      if (own.length) {
        el.textContent = '身份：' + own[0].alias;
        el.title = '当前身份（用于签名/解密）：' + own[0].alias;
      } else {
        el.textContent = '身份：尚未生成我的密钥';
        el.title = '请先到“密钥与信任”页生成我的密钥';
      }
    } catch (e) {
      el.textContent = '身份：—';
    }
  }

  /** 退出应用（有活动任务时二次确认并可强制退出）。 */
  function initQuitButton() {
    var btn = qs('#ws-quit-btn');
    if (!btn || btn.dataset.bound) return;
    btn.dataset.bound = '1';
    btn.addEventListener('click', function () {
      confirmAction({
        title: '退出应用？',
        lines: [
          '退出后本页面将无法继续使用，正在处理的任务会被中断。',
          '关闭浏览器页面不等于退出应用；退出会清理会话与临时文件。'
        ],
        confirmLabel: '退出应用',
        danger: true,
        onConfirm: async function () {
          try {
            await api('POST', '/api/app/quit', { force: false });
            showQuitDone();
          } catch (err) {
            if (err && err.code === 'jobs_active') {
              confirmAction({
                title: '仍有任务在进行',
                lines: ['当前还有加解密任务在运行，强制退出会中断它，可能留下未完成的临时文件（应用重启后会自动清理）。', '确定要强制退出吗？'],
                confirmLabel: '强制退出',
                danger: true,
                onConfirm: async function () {
                  try {
                    await api('POST', '/api/app/quit', { force: true });
                    showQuitDone();
                  } catch (err2) {
                    banner(err2.message || '退出失败。', 'danger', 6000);
                  }
                }
              });
            } else {
              banner(err.message || '退出失败。', 'danger', 6000);
            }
          }
        }
      });
    });
  }

  function showQuitDone() {
    var msg = '应用已退出，可以关闭此页面。';
    banner(msg, 'success', 30000);
    announce(msg);
    qsa('button, input, select, textarea, a.btn').forEach(function (el) {
      if (el.id !== 'ws-quit-btn') el.disabled = true;
    });
  }

  /** 锁定密钥库（页头按钮，若存在）。 */
  function initLockButton() {
    var btn = qs('#ws-lock-btn');
    if (!btn || btn.dataset.bound) return;
    btn.dataset.bound = '1';
    btn.addEventListener('click', async function () {
      confirmAction({
        title: '立即锁定密钥库？',
        lines: ['锁定后需要重新输入主口令才能继续加解密与密钥操作。', '已完成的任务结果仍可查看。'],
        confirmLabel: '锁定',
        onConfirm: async function () {
          try {
            await api('POST', '/api/vault/lock', {});
            banner('密钥库已锁定。', 'success', 4000);
            await refreshVaultStatus();
            document.dispatchEvent(new CustomEvent('ws:vault-locked'));
          } catch (err) {
            banner(err.message || '锁定失败。', 'danger', 5000);
          }
        }
      });
    });
  }

  /** 启动页头周期刷新（状态 + 身份）。 */
  function initHeader() {
    initQuitButton();
    initLockButton();
    refreshVaultStatus().then(function (status) {
      refreshIdentity();
      document.dispatchEvent(new CustomEvent('ws:vault-status', { detail: status }));
    });
    if (!statusTimer) {
      statusTimer = setInterval(function () {
        refreshVaultStatus().then(function () { refreshIdentity(); });
      }, 20000);
    }
  }

  /* ------------------------------------------------------------------ */
  /* beforeunload：仅在有活动任务时提示                                   */
  /* ------------------------------------------------------------------ */

  var unloadGuardActive = false;
  function setUnloadGuard(active) {
    if (active === unloadGuardActive) return;
    unloadGuardActive = !!active;
    if (unloadGuardActive) {
      window.addEventListener('beforeunload', beforeUnloadHandler);
    } else {
      window.removeEventListener('beforeunload', beforeUnloadHandler);
    }
  }
  function beforeUnloadHandler(e) {
    e.preventDefault();
    e.returnValue = ''; // 具体文案由浏览器决定；不写入任何标识
  }

  /* ------------------------------------------------------------------ */
  /* 帮助页：复制诊断信息（不含路径与口令）                                */
  /* ------------------------------------------------------------------ */

  function initHelpPage() {
    var btn = qs('#ws-copy-diagnostics');
    if (!btn || btn.dataset.bound) return;
    btn.dataset.bound = '1';
    btn.addEventListener('click', async function () {
      var lines = ['websm2 诊断信息（不含口令与文件路径）'];
      try {
        var info = await api('GET', '/api/app/info');
        lines.push('版本：' + (info.version || '—'));
        lines.push('端口：' + (info.port || '—'));
        lines.push('地址：' + (info.url || '—'));
        lines.push('密钥库标签：' + (info.keyringLabel || '—'));
        lines.push('日志标签：' + (info.logLabel || '—'));
        lines.push('活动任务数：' + (info.activeJobs !== undefined ? info.activeJobs : '—'));
        lines.push('密钥库会话状态：' + (info.vaultState || '—'));
        lines.push('密钥库文件状态：' + (info.vaultFileState || '—'));
      } catch (e) {
        lines.push('（无法读取应用信息：' + (e.code || 'error') + '）');
      }
      try {
        var status = await api('GET', '/api/vault/status');
        lines.push('密钥库条目数：' + (status.recordCount !== undefined ? status.recordCount : '—'));
        lines.push('自动锁定（秒）：' + (status.autoLockSeconds !== undefined ? status.autoLockSeconds : '—'));
      } catch (e) { /* 忽略 */ }
      lines.push('复制时间：' + new Date().toISOString());
      await copyWithFeedback(lines.join('\n'), '诊断信息已复制');
    });
  }

  /* ------------------------------------------------------------------ */
  /* 分段切换（首页“文件 / 文本”）                                        */
  /* 标记：按钮 [data-ws-tab="x"]，面板 [data-ws-panel="x"]；仅切换 hidden。 */
  /* ------------------------------------------------------------------ */

  function initTabs() {
    var tabs = qsa('[data-ws-tab]');
    if (!tabs.length || tabs[0].dataset.bound) return;

    function activate(name, focus) {
      tabs.forEach(function (tab) {
        var on = tab.dataset.wsTab === name;
        tab.classList.toggle('is-active', on);
        tab.setAttribute('aria-selected', on ? 'true' : 'false');
        tab.tabIndex = on ? 0 : -1;
        if (on && focus) tab.focus();
      });
      qsa('[data-ws-panel]').forEach(function (panel) {
        panel.hidden = panel.dataset.wsPanel !== name;
      });
    }

    tabs.forEach(function (tab, index) {
      tab.dataset.bound = '1';
      tab.addEventListener('click', function () { activate(tab.dataset.wsTab, false); });
      tab.addEventListener('keydown', function (e) {
        var next = null;
        if (e.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
        else if (e.key === 'ArrowLeft') next = tabs[(index - 1 + tabs.length) % tabs.length];
        else if (e.key === 'Home') next = tabs[0];
        else if (e.key === 'End') next = tabs[tabs.length - 1];
        if (next) {
          e.preventDefault();
          activate(next.dataset.wsTab, true);
        }
      });
    });
  }

  /* ------------------------------------------------------------------ */
  /* 自动初始化：页头、分段切换与帮助页（幂等，页面脚本可重复调用）        */
  /* ------------------------------------------------------------------ */

  function autoInit() {
    if (qs('#ws-quit-btn') || qs('#ws-vault-badge')) {
      initHeader();
    }
    initTabs();
    initHelpPage();
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoInit);
  } else {
    autoInit();
  }

  /* ------------------------------------------------------------------ */
  /* 导出                                                                */
  /* ------------------------------------------------------------------ */

  return {
    h: h, qs: qs, qsa: qsa, uuid: uuid,
    csrfToken: csrfToken,
    api: api, ApiError: ApiError,
    fmtBytes: fmtBytes, fmtDateTime: fmtDateTime, fmtSeconds: fmtSeconds, fmtRate: fmtRate,
    utf8Bytes: utf8Bytes,
    banner: banner, announce: announce,
    copyText: copyText, copyWithFeedback: copyWithFeedback,
    confirmAction: confirmAction,
    renderError: renderError,
    openDialog: openDialog, openSaveDialog: openSaveDialog,
    pollDialog: pollDialog, cancelDialog: cancelDialog,
    phaseLabel: phaseLabel,
    refreshVaultStatus: refreshVaultStatus, refreshIdentity: refreshIdentity,
    initHeader: initHeader, initTabs: initTabs,
    setUnloadGuard: setUnloadGuard,
    initHelpPage: initHelpPage,
    vaultStatus: function () { return vaultStatusCache; }
  };
})();
