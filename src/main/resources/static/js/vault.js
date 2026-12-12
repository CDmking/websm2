/* websm2 首页与首次向导脚本（vault.js）
 *
 * 职责：
 * - index.html：文件任务卡、文本任务卡、容器预览、任务进度/结果卡、锁定遮罩、刷新恢复。
 * - init.html：4 步首次向导（欢迎 → 主口令 → 生成“我的密钥” → 示例文本自测 + 检查清单）。
 *
 * 约束：零浏览器持久化（状态只放内存变量）；CSP 无内联脚本/事件；
 * 所有服务端/用户文本用 textContent / DOM API 渲染。
 */
(function () {
  'use strict';

  var WS = window.WS;
  var MAX_TEXT_BYTES = 1048576; // 1 MiB UTF-8，提交前拦住

  /* ================================================================== */
  /* 内存状态（不写任何浏览器存储）                                       */
  /* ================================================================== */

  var state = {
    keys: [],                // KeyItem 列表
    ownKeyId: null,          // 默认“我的密钥”keyId
    dialogId: null,          // 当前文件对话框
    dialogPurpose: null,     // FILE_ENCRYPT / FILE_DECRYPT
    dialogInfo: null,        // 最近一次 DialogInfo
    inspect: null,           // 容器预览
    jobId: null,             // 当前任务
    jobTimer: null,
    jobCache: null,
    outputDialogId: null,    // “另存为”得到的输出对话框
    locked: true,
    fileState: 'OK',
    sessionState: 'LOCKED',
    baseTitle: document.title
  };

  function $(id) { return document.getElementById(id); }

  /* ================================================================== */
  /* 入口                                                                */
  /* ================================================================== */

  function boot() {
    WS.initHeader();
    // 首次向导页没有 #init-wizard 容器，用向导第 1 步的 section 作为页面标记
    if ($('wizard-step-1')) {
      initWizard();
      return;
    }
    if ($('file-card')) {
      initIndex();
    }
    WS.initHelpPage();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }

  /* ================================================================== */
  /* 首页：初始化                                                        */
  /* ================================================================== */

  function initIndex() {
    bindFileCard();
    bindTextCard();
    bindJobCard();
    bindLockOverlay();

    document.addEventListener('ws:vault-status', function (ev) {
      applyVaultStatus(ev.detail);
    });
    document.addEventListener('ws:vault-locked', function () {
      showLockOverlay();
    });

    restoreFromServer();
  }

  /** 根据服务端状态应用锁定/遮罩；MISSING 引导去首次向导。 */
  function applyVaultStatus(status) {
    if (!status) return;
    state.sessionState = status.sessionState;
    state.fileState = status.fileState;
    var unlocked = status.sessionState === 'UNLOCKED';
    state.locked = !unlocked;
    setMainDisabled(!unlocked);
    if (unlocked) {
      hideLockOverlay();
      updateActionButtons();
      loadKeys().then(function () {
        // 解锁后刷新身份由页头定时器负责
      });
    } else {
      showLockOverlay();
      clearSensitiveUi();
    }
  }

  function setMainDisabled(disabled) {
    var main = $('main-content');
    if (!main) return;
    WS.qsa('button, input, select, textarea', main).forEach(function (el) {
      el.disabled = disabled;
    });
    if (disabled) {
      main.setAttribute('aria-hidden', 'true');
    } else {
      main.removeAttribute('aria-hidden');
    }
  }

  /** 刷新后恢复：当前对话框 + 最近任务（不依赖浏览器存储）。 */
  async function restoreFromServer() {
    // 1) 密钥库状态（页头已发起一次，这里确保拿到结果）
    var status = await WS.refreshVaultStatus();
    if (status) applyVaultStatus(status);

    // 2) 当前对话框
    try {
      var info = await WS.api('GET', '/api/dialog/current');
      if (info && info.state === 'SELECTED' && info.dialogId) {
        state.dialogId = info.dialogId;
        state.dialogPurpose = info.purpose || null;
        state.dialogInfo = info;
        renderSelectedFile(info);
        if (shouldInspect(info)) inspectContainer();
        WS.announce('已恢复上次选择的文件：' + (info.fileName || ''));
      }
    } catch (e) { /* 无活动对话框 */ }

    // 3) 最近任务
    try {
      var recent = await WS.api('GET', '/api/jobs/recent');
      var items = (recent && recent.items) || [];
      renderRecentJobs(items);
      var running = items.filter(function (j) {
        return j.state === 'RUNNING' || j.state === 'QUEUED';
      })[0];
      if (running) {
        startJobPolling(running.id);
      } else if (items.length) {
        renderJobView(items[0]); // 展示最近一个任务的结果
      }
    } catch (e) { /* 忽略 */ }
  }

  /* ================================================================== */
  /* 密钥列表 → 收件人/签名者选择                                         */
  /* ================================================================== */

  /**
   * 可作为加密接收方的密钥。
   * <p>
   * 加密只需要公钥，所以“我的密钥对”和“导入的联系人公钥”都应出现；
   * 必须按服务端返回的用途位 SEND（可发给对方）筛选，而不是按 type === 'KEYPAIR'：
   * 导入的联系人公钥记录类型是 PUBLIC，按 KEYPAIR 过滤会让它永远不出现在下拉框里。
   */
  function recipientKeys() {
    return state.keys.filter(function (k) {
      return Array.isArray(k.usage) && k.usage.indexOf('SEND') >= 0;
    });
  }

  async function loadKeys() {
    try {
      var res = await WS.api('GET', '/api/keys');
      state.keys = (res && res.items) || [];
    } catch (e) {
      state.keys = [];
    }
    var own = state.keys.filter(function (k) { return k.trust === 'OWN' && k.hasPrivateKey; });
    if (own.length) state.ownKeyId = own[0].keyId;
    var recipients = recipientKeys();
    fillKeySelect($('encrypt-recipient'), recipients, state.ownKeyId, '选择接收方（谁能打开）');
    fillKeySelect($('encrypt-signer'), own, state.ownKeyId, '选择签名者（谁签的）');
    fillKeySelect($('text-recipient'), recipients, state.ownKeyId, '选择接收方（谁能打开）');
    fillKeySelect($('text-signer'), own, state.ownKeyId, '选择签名者（谁签的）');
    if (!state.keys.length) {
      WS.banner('密钥库里还没有密钥。请先到“密钥与信任”页生成或导入密钥。', 'warning', 8000);
    }
  }

  function fillKeySelect(select, items, preferredKeyId, emptyLabel) {
    if (!select) return;
    // 重建选项时保留用户当前选择：任务完成后会再次 loadKeys()，
    // 若总是回退到“我的密钥”，会把已选的联系人静默换掉，导致下一份文件误加密给自己。
    var previousKeyId = select.value;
    select.textContent = '';
    if (!items.length) {
      select.appendChild(document.createElement('option'));
      select.options[0].textContent = emptyLabel || '（无可用密钥）';
      select.value = '';
      return;
    }
    items.forEach(function (k) {
      var opt = document.createElement('option');
      opt.value = k.keyId;
      opt.textContent = k.alias + '（' + (k.type === 'KEYPAIR' ? '我的密钥对' : '联系人公钥')
        + (k.trust === 'UNVERIFIED' ? '，未验证' : '') + '）';
      select.appendChild(opt);
    });
    var wanted = [previousKeyId, preferredKeyId].filter(function (keyId) {
      return !!keyId && items.some(function (k) { return k.keyId === keyId; });
    })[0];
    select.value = wanted || items[0].keyId;
  }

  /* ================================================================== */
  /* 文件卡                                                              */
  /* ================================================================== */

  function bindFileCard() {
    var pickEncrypt = $('btn-pick-encrypt');
    var pickDecrypt = $('btn-pick-decrypt');
    if (pickEncrypt) pickEncrypt.addEventListener('click', function () { pickFile('FILE_ENCRYPT'); });
    if (pickDecrypt) pickDecrypt.addEventListener('click', function () { pickFile('FILE_DECRYPT'); });

    var btnEnc = $('btn-encrypt');
    var btnDec = $('btn-decrypt');
    if (btnEnc) btnEnc.addEventListener('click', submitEncrypt);
    if (btnDec) btnDec.addEventListener('click', submitDecrypt);

    var btnRemove = $('btn-file-remove');
    if (btnRemove) btnRemove.addEventListener('click', function () {
      cancelCurrentDialog();
      resetFileCard();
    });

    var btnFront = $('btn-dialog-front');
    if (btnFront) btnFront.addEventListener('click', function () {
      // 无“置前”HTTP 接口：重新聚焦页面并提示用户查看系统窗口
      window.focus();
      WS.announce('请查看任务栏或屏幕上的 Windows 文件选择窗口。');
      WS.banner('如果窗口仍被挡住，请在任务栏中点击它。', 'info', 5000);
    });

    var btnCancel = $('btn-dialog-cancel');
    if (btnCancel) btnCancel.addEventListener('click', async function () {
      if (state.dialogId) {
        await WS.cancelDialog(state.dialogId);
        WS.announce('已取消等待。');
      }
      setDialogStatus('');
      hide($('dialog-controls'));
    });

    var btnSaveAs = $('btn-save-as');
    if (btnSaveAs) btnSaveAs.addEventListener('click', openSaveAsDialog);
  }

  function shouldInspect(info) {
    if (!info || !info.fileName) return false;
    return info.fileName.toLowerCase().endsWith('.smc');
  }

  async function pickFile(purpose) {
    resetFileCard();
    state.dialogPurpose = purpose;
    setDialogStatus('正在打开 Windows 文件选择窗口…');
    show($('dialog-controls'));
    try {
      var dialogId = await WS.openDialog(purpose);
      state.dialogId = dialogId;
      var info = await WS.pollDialog(dialogId, function (tick) {
        if (tick.state === 'OPENING') {
          setDialogStatus('正在打开 Windows 文件选择窗口…');
        } else if (tick.state === 'SELECTED') {
          setDialogStatus('已弹出系统文件窗口并完成选择。');
        }
      });
      hide($('dialog-controls'));
      if (info.state === 'SELECTED') {
        state.dialogInfo = info;
        renderSelectedFile(info);
        if (shouldInspect(info)) inspectContainer();
        WS.announce('已选择文件：' + (info.fileName || ''));
      } else if (info.state === 'CANCELLED') {
        setDialogStatus('已取消选择。');
        state.dialogId = null;
      } else if (info.state === 'EXPIRED') {
        setDialogStatus('选择窗口已过期（超过 30 分钟）。请重新选择文件。');
        state.dialogId = null;
      } else {
        setDialogStatus('');
        WS.renderError($('file-error'), {
          code: 'dialog_error',
          title: '没有打开文件选择窗口',
          message: '可能被其他窗口挡住，或系统拒绝。',
          cause: info.error || null,
          next: ['重试', '查看详情']
        });
        state.dialogId = null;
      }
    } catch (err) {
      hide($('dialog-controls'));
      state.dialogId = null;
      setDialogStatus('');
      WS.renderError($('file-error'), err);
    }
  }

  async function cancelCurrentDialog() {
    if (state.dialogId) {
      await WS.cancelDialog(state.dialogId);
      state.dialogId = null;
    }
  }

  function setDialogStatus(text) {
    var el = $('dialog-status');
    if (el) el.textContent = text || '';
  }

  function resetFileCard() {
    state.dialogInfo = null;
    state.inspect = null;
    state.outputDialogId = null;
    hide($('file-preview'));
    hide($('inspect-card'));
    hide($('signer-panel'));
    setDialogStatus('');
    hide($('dialog-controls'));
    var errEl = $('file-error');
    if (errEl) errEl.textContent = '';
    updateActionButtons();
  }

  /** 渲染“已选择”预览：文件名、大小、修改时间、输出名规则。 */
  function renderSelectedFile(info) {
    var card = $('file-preview');
    if (!card) return;
    $('fp-name').textContent = info.fileName || '—';
    $('fp-size').textContent = WS.fmtBytes(info.size);
    $('fp-mtime').textContent = WS.fmtDateTime(info.modifiedAt);
    $('fp-dir').textContent = info.directoryName || '—';

    var fileName = info.fileName || '';
    var isSmc = fileName.toLowerCase().endsWith('.smc');
    var outputName;
    if (state.dialogPurpose === 'FILE_ENCRYPT') {
      outputName = fileName + '.smc';
    } else if (isSmc) {
      outputName = fileName.slice(0, -4);
    } else {
      outputName = fileName;
    }
    $('fp-output').textContent = outputName || '—';
    $('fp-note').textContent = '输出保存在源文件同目录；不会覆盖已有文件，重名时自动编号（如 “' +
      outputName.replace(/(\.[^.]+)?$/, ' (1)$1') + '”）。';
    show(card);
    updateActionButtons();
  }

  function updateActionButtons() {
    var hasSelection = !!(state.dialogInfo && state.dialogId);
    var enc = $('btn-encrypt');
    var dec = $('btn-decrypt');
    var saveAs = $('btn-save-as');
    if (enc) enc.disabled = state.locked || !hasSelection || state.dialogPurpose !== 'FILE_ENCRYPT';
    if (dec) dec.disabled = state.locked || !hasSelection || state.dialogPurpose !== 'FILE_DECRYPT';
    if (saveAs) saveAs.hidden = true; // 仅在预检失败需要“另存为”时显示
    // 选中文件后不再需要“先选择文件”的提示
    var hint = WS.qs('#file-card .ws-actions__hint');
    if (hint) hint.hidden = hasSelection;
  }

  /* ------------------------------------------------------------------ */
  /* 容器预览（发给谁 / 谁签的 / 指纹 / 签名未验证）                       */
  /* ------------------------------------------------------------------ */

  async function inspectContainer() {
    if (!state.dialogId) return;
    var card = $('inspect-card');
    var body = $('inspect-body');
    if (!card || !body) return;
    show(card);
    body.textContent = '正在读取容器信息…';
    hide($('signer-panel'));
    try {
      var preview = await WS.api('POST', '/api/containers/inspect', { dialogId: state.dialogId });
      state.inspect = preview;
      renderInspect(preview);
    } catch (err) {
      body.textContent = '';
      if (err && err.code === 'not_container') {
        body.textContent = '这不是本工具的密文容器（缺少 WSM2 头）。如果这是要解密的文件，请确认它由 websm2 加密。';
      } else {
        WS.renderError(body, err);
      }
    }
  }

  function renderInspect(preview) {
    var body = $('inspect-body');
    body.textContent = '';
    var rows = [
      ['文件名', preview.fileName],
      ['发给谁', preview.recipientAlias || (preview.recipientKeyId ? '密钥 ' + preview.recipientKeyId.slice(0, 8) + '…（本机密钥库中未找到别名）' : '—')],
      ['谁签的', preview.signerAlias || (preview.signerTrust === 'ABSENT' ? '未知签名者' : '—')],
      ['签名状态', preview.signaturePresent ? '有签名；预览阶段签名未验证（解密时才会真正验签）' : '无签名'],
      ['明文大小', WS.fmtBytes(preview.plainSize)],
      ['分块数', String(preview.chunkCount !== undefined ? preview.chunkCount : '—')]
    ];
    var dl = document.createElement('dl');
    dl.className = 'row mb-2';
    rows.forEach(function (pair) {
      var dt = document.createElement('dt');
      dt.className = 'col-sm-4 col-6';
      dt.textContent = pair[0];
      var dd = document.createElement('dd');
      dd.className = 'col-sm-8 col-6';
      dd.textContent = pair[1] === null || pair[1] === undefined ? '—' : String(pair[1]);
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    body.appendChild(dl);

    if (preview.signerFingerprint) {
      var fpWrap = document.createElement('div');
      fpWrap.className = 'ws-fp-row';
      var fpLabel = document.createElement('span');
      fpLabel.className = 'ws-muted-note';
      fpLabel.textContent = '签名者指纹：';
      var fp = document.createElement('span');
      fp.className = 'ws-fingerprint-grouped';
      fp.textContent = preview.signerFingerprint;
      fpWrap.appendChild(fpLabel);
      fpWrap.appendChild(fp);
      var copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-sm btn-outline-secondary';
      copyBtn.textContent = '复制指纹';
      copyBtn.addEventListener('click', function () {
        WS.copyWithFeedback(preview.signerFingerprint, '指纹已复制');
      });
      fpWrap.appendChild(copyBtn);
      body.appendChild(fpWrap);
    }

    var badge = document.createElement('span');
    badge.className = 'badge text-bg-warning';
    badge.textContent = '签名未验证';
    body.appendChild(badge);

    // 未知签名者 → 导入并信任入口
    var panel = $('signer-panel');
    if (panel) {
      if (preview.signerTrust === 'ABSENT') {
        panel.hidden = false;
        $('signer-panel-text').textContent = '此文件的签名者不在你的信任列表中。请先通过可信渠道核对指纹，再导入并信任；导入后无需重新选择文件，可直接继续解密。';
        $('signer-fingerprint').textContent = preview.signerFingerprint || '—';
      } else {
        panel.hidden = true;
      }
    }

    var importBtn = $('btn-import-signer');
    if (importBtn && !importBtn.dataset.bound) {
      importBtn.dataset.bound = '1';
      importBtn.addEventListener('click', importSignerFromInspect);
    }
    if (importBtn) importBtn.textContent = '核对指纹并导入信任';

    // 收件人不匹配提示
    if (preview.reason === 'recipient_key_missing') {
      var note = document.createElement('p');
      note.className = 'text-danger mt-2 mb-0';
      note.textContent = '这份文件不是发给你的密钥。请让发送方用你的公钥重新加密，或换一个文件。';
      body.appendChild(note);
    }
  }

  /** 从容器预览导入未知签名者，然后用同一 dialogId 续跑解密。 */
  function importSignerFromInspect() {
    var preview = state.inspect;
    if (!preview || !state.dialogId) return;
    WS.confirmAction({
      title: '导入并信任此签名者？',
      lines: [
        '请先通过可信渠道（电话、当面、另一条聊天渠道）核对下面这个指纹是否与对方一致：',
        '指纹：' + (preview.signerFingerprint || '—'),
        '导入后此人将成为“已信任”联系人，可用于验签与继续解密。',
        '注意：签名验证通过只证明对方持有私钥，不等于法律身份认证。'
      ],
      confirmLabel: '指纹一致，导入并信任',
      onConfirm: async function () {
        try {
          await WS.api('POST', '/api/keys/import-signer', {
            dialogId: state.dialogId,
            signerKeyId: preview.signerKeyId,
            fingerprint: preview.signerFingerprint,
            confirm: true
          });
          WS.banner('已导入并信任签名者。继续解密…', 'success', 4000);
          await loadKeys();
          await submitDecrypt(); // 同一 dialogId 续跑，不重新选文件
        } catch (err) {
          WS.banner(err.message || '导入失败。', 'danger', 6000);
        }
      }
    });
  }

  /* ================================================================== */
  /* 文件加密/解密提交与任务轮询                                          */
  /* ================================================================== */

  async function submitEncrypt() {
    var errEl = $('file-error');
    errEl.textContent = '';
    var recipient = $('encrypt-recipient') ? $('encrypt-recipient').value : '';
    var signer = $('encrypt-signer') ? $('encrypt-signer').value : '';
    if (!state.dialogId) {
      WS.banner('请先选择要加密的文件。', 'warning', 4000);
      return;
    }
    if (!recipient || !signer) {
      WS.banner('请先选择接收方与签名者（默认是你的“我的密钥”）。', 'warning', 5000);
      return;
    }
    var body = {
      dialogId: state.dialogId,
      recipientKeyId: recipient,
      signerKeyId: signer,
      idempotencyKey: WS.uuid()
    };
    if (state.outputDialogId) body.outputDialogId = state.outputDialogId;
    try {
      var res = await WS.api('POST', '/api/files/encrypt', body);
      startJobPolling(res.jobId);
    } catch (err) {
      handleFileError(err, 'encrypt');
    }
  }

  async function submitDecrypt() {
    var errEl = $('file-error');
    errEl.textContent = '';
    if (!state.dialogId) {
      WS.banner('请先选择要解密的文件。', 'warning', 4000);
      return;
    }
    var body = { dialogId: state.dialogId, idempotencyKey: WS.uuid() };
    if (state.outputDialogId) body.outputDialogId = state.outputDialogId;
    try {
      var res = await WS.api('POST', '/api/files/decrypt', body);
      startJobPolling(res.jobId);
    } catch (err) {
      handleFileError(err, 'decrypt');
    }
  }

  /** 文件提交阶段的错误：未知签名者走导入闭环；目录问题提供“另存为”。 */
  function handleFileError(err, mode) {
    var errEl = $('file-error');
    if (err && err.code === 'signer_untrusted') {
      // 文件场景：引导使用容器预览里的“核对指纹并导入信任”（同一 dialogId 续跑）
      var panel = $('signer-panel');
      var actions = [];
      if (panel && !panel.hidden) {
        actions.push({
          label: '前往核对指纹并导入',
          className: 'btn-outline-primary',
          onClick: function () {
            panel.scrollIntoView({ block: 'center' });
            var fp = $('signer-fingerprint');
            if (fp) fp.focus && fp.focus();
          }
        });
      }
      actions.push({ label: '重新选择文件', className: 'btn-outline-secondary', onClick: function () { resetFileCard(); } });
      WS.renderError(errEl, {
        code: err.code,
        title: err.title || '签名者尚未信任',
        message: err.message || '此文件的签名者不在本机信任列表中。',
        cause: err.cause,
        next: err.next && err.next.length ? err.next : ['核对指纹', '导入并信任此人', '重新选择文件'],
        detail: err.detail
      }, actions);
      return;
    }
    var actions = [];
    var needsSaveAs = err && (err.code === 'disk_full' || err.code === 'dir_not_writable' ||
      (err.status === 507));
    if (needsSaveAs && state.dialogId) {
      actions.push({
        label: '另存为…（选择输出位置）',
        className: 'btn-outline-primary',
        onClick: openSaveAsDialog
      });
    }
    actions.push({ label: '重新选择文件', className: 'btn-outline-secondary', onClick: function () { resetFileCard(); } });
    WS.renderError(errEl, err, actions);
    if (needsSaveAs) show($('btn-save-as'));
  }

  /** “另存为”：打开保存对话框，得到 outputDialogId 后提示重新提交。 */
  async function openSaveAsDialog() {
    if (!state.dialogId) return;
    try {
      var suggested = 'output';
      var dialogId = await WS.openSaveDialog('OUTPUT_SAVE', suggested, '');
      var info = await WS.pollDialog(dialogId, function (tick) {
        setDialogStatus(tick.state === 'OPENING' ? '正在打开保存对话框…' : '');
      });
      hide($('dialog-controls'));
      setDialogStatus('');
      if (info.state === 'SELECTED') {
        state.outputDialogId = dialogId;
        WS.banner('输出位置已选择（' + (info.fileName || '未命名') + '）。请再次点击加密/解密按钮。', 'success', 8000);
        hide($('btn-save-as'));
      } else if (info.state === 'CANCELLED') {
        WS.banner('已取消另存为。', 'info', 3000);
      } else {
        WS.banner('保存对话框未成功（' + info.state + '）。', 'warning', 5000);
      }
    } catch (err) {
      WS.renderError($('file-error'), err);
    }
  }

  /* ------------------------------------------------------------------ */
  /* 任务轮询                                                            */
  /* ------------------------------------------------------------------ */

  function bindJobCard() {
    var cancelBtn = $('btn-job-cancel');
    if (cancelBtn) cancelBtn.addEventListener('click', async function () {
      if (!state.jobId) return;
      WS.confirmAction({
        title: '取消任务？',
        lines: ['取消后会删除处理中的临时文件，不会产生最终输出。'],
        confirmLabel: '取消任务',
        danger: true,
        onConfirm: async function () {
          try {
            await WS.api('POST', '/api/jobs/' + encodeURIComponent(state.jobId) + '/cancel', {});
            WS.announce('已发送取消请求。');
          } catch (err) {
            WS.banner(err.message || '取消失败。', 'danger', 5000);
          }
        }
      });
    });
  }

  function startJobPolling(jobId) {
    if (state.jobTimer) clearInterval(state.jobTimer);
    state.jobTimer = null;
    state.jobId = jobId;
    state.jobCache = null;
    WS.setUnloadGuard(true);
    var card = $('job-card');
    if (card) card.hidden = false;
    var errEl = $('file-error');
    if (errEl) errEl.textContent = '';
    hide($('btn-save-as'));
    WS.announce('任务已开始。');

    var tick = async function () {
      try {
        var job = await WS.api('GET', '/api/jobs/' + encodeURIComponent(jobId));
        state.jobCache = job;
        renderJobView(job);
        if (job.state === 'SUCCEEDED' || job.state === 'FAILED' ||
            job.state === 'CANCELED' || job.state === 'EXPIRED') {
          clearInterval(state.jobTimer);
          state.jobTimer = null;
          WS.setUnloadGuard(false);
          document.title = state.baseTitle;
          if (job.state === 'SUCCEEDED') {
            WS.announce('任务完成。');
          } else if (job.state === 'CANCELED') {
            WS.announce('任务已取消，未产生输出文件。');
          }
          loadKeys(); // 任务可能改变可用密钥状态（一般不会），保持简单
        }
      } catch (err) {
        clearInterval(state.jobTimer);
        state.jobTimer = null;
        WS.setUnloadGuard(false);
        document.title = state.baseTitle;
        if (err && err.status === 410) {
          WS.banner('任务已过期（超过 30 分钟）。', 'warning', 6000);
        } else {
          WS.renderError($('job-error'), err);
        }
      }
    };
    tick();
    state.jobTimer = setInterval(tick, 500);
  }

  function renderJobView(job) {
    var card = $('job-card');
    if (!card) return;
    card.hidden = false;
    var kindName = job.kind === 'FILE_ENCRYPT' ? '文件加密' : '文件解密';

    $('job-kind').textContent = kindName;
    $('job-phase').textContent = WS.phaseLabel(job);

    var percent = typeof job.percent === 'number' ? job.percent : 0;
    var bar = $('job-bar');
    bar.style.width = Math.min(100, Math.max(0, percent)) + '%';
    bar.parentElement.setAttribute('aria-valuenow', String(percent));
    $('job-percent').textContent = percent + '%';
    $('job-rate').textContent = WS.fmtRate(job.rateBytesPerSec);
    $('job-eta').textContent = job.etaSeconds !== null && job.etaSeconds !== undefined
      ? '预计剩余 ' + WS.fmtSeconds(job.etaSeconds) : '—';

    var running = job.state === 'RUNNING' || job.state === 'QUEUED';
    var cancelBtn = $('btn-job-cancel');
    cancelBtn.hidden = !(running && job.cancelable);
    cancelBtn.disabled = !running;

    // 标题进度
    if (running) {
      document.title = percent + '% · ' + WS.phaseLabel(job) + ' – websm2';
    }

    var resultEl = $('job-result');
    var errorEl = $('job-error');
    resultEl.textContent = '';
    errorEl.textContent = '';

    if (job.state === 'SUCCEEDED' && job.result) {
      renderResultCard(resultEl, job);
    } else if (job.state === 'FAILED' && job.error) {
      renderJobError(errorEl, job);
    } else if (job.state === 'CANCELED') {
      var c = document.createElement('div');
      c.className = 'alert alert-secondary mb-0';
      c.textContent = '任务已取消，未产生最终文件。';
      resultEl.appendChild(c);
    } else if (job.state === 'EXPIRED') {
      var e = document.createElement('div');
      e.className = 'alert alert-warning mb-0';
      e.textContent = '任务已过期。';
      resultEl.appendChild(e);
    }
  }

  /** 结果卡：谁能打开 / 谁签的 / 保存在哪 / 是否上传。 */
  function renderResultCard(container, job) {
    var r = job.result;
    var card = document.createElement('div');
    card.className = 'ws-card ws-result-ok p-3';
    var title = document.createElement('h3');
    title.className = 'h6 text-success mb-2';
    title.textContent = (job.kind === 'FILE_ENCRYPT' ? '加密完成' : '解密完成') + '：' + (r.fileName || '');
    card.appendChild(title);

    var dl = document.createElement('dl');
    dl.className = 'row mb-2';
    var rows = [
      ['谁能打开', job.kind === 'FILE_ENCRYPT'
        ? (r.recipientAlias || '接收方密钥对应的私钥持有者')
        : '你（本机私钥已验证）'],
      ['谁签的', r.signedByAlias || '—'],
      ['保存在哪', '源文件同目录（' + (r.outputDirectoryName || '见文件名') + '），文件名：' + (r.fileName || '—')],
      ['大小', WS.fmtBytes(r.size)],
      ['是否上传', '没有。文件内容只在本机处理，不经过网络。'],
      ['耗时', WS.fmtSeconds(Math.round((r.durationMillis || 0) / 1000))]
    ];
    rows.forEach(function (pair) {
      var dt = document.createElement('dt');
      dt.className = 'col-sm-4 col-6';
      dt.textContent = pair[0];
      var dd = document.createElement('dd');
      dd.className = 'col-sm-8 col-6';
      dd.textContent = pair[1];
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    card.appendChild(dl);

    if (r.revealable !== false) {
      var revealBtn = document.createElement('button');
      revealBtn.type = 'button';
      revealBtn.className = 'btn btn-sm btn-outline-success';
      revealBtn.textContent = '在资源管理器中定位';
      revealBtn.addEventListener('click', async function () {
        try {
          await WS.api('POST', '/api/reveal', { jobId: job.id });
          WS.banner('已在资源管理器中定位输出文件。', 'success', 4000);
        } catch (err) {
          WS.renderError(container, err);
        }
      });
      card.appendChild(revealBtn);
    }
    container.appendChild(card);
  }

  /** 失败卡：三个问题（发生了什么/为什么/下一步）。 */
  function renderJobError(container, job) {
    var err = job.error || {};
    var actions = [{ label: '重新选择文件', className: 'btn-outline-secondary', onClick: function () { resetFileCard(); } }];
    WS.renderError(container, {
      code: err.code || 'job_failed',
      title: err.title || '任务失败',
      message: err.message || '任务未能完成。',
      cause: null,
      next: ['查看详情', '重新选择文件'],
      detail: err.detail || null
    }, actions);
  }

  /** 最近任务列表（刷新后重建）。 */
  function renderRecentJobs(items) {
    var list = $('recent-jobs');
    if (!list) return;
    list.textContent = '';
    if (!items.length) {
      // 没有任务时不渲染整块空卡，避免页面上出现一条孤立的占位文字
      list.hidden = true;
      return;
    }
    list.hidden = false;
    var heading = document.createElement('h3');
    heading.className = 'ws-recent__title';
    var headingIcon = document.createElement('i');
    headingIcon.className = 'bi bi-clock-history';
    headingIcon.setAttribute('aria-hidden', 'true');
    heading.appendChild(headingIcon);
    heading.appendChild(document.createTextNode('最近任务（刷新后自动恢复，不保存在浏览器）'));
    list.appendChild(heading);
    items.slice(0, 5).forEach(function (job) {
      var row = document.createElement('div');
      row.className = 'ws-recent__row';
      var stateText = { RUNNING: '进行中', QUEUED: '排队中', SUCCEEDED: '已完成', FAILED: '失败', CANCELED: '已取消', EXPIRED: '已过期' }[job.state] || job.state;

      var state = document.createElement('span');
      state.className = 'ws-recent__state';
      state.dataset.state = job.state;
      state.textContent = stateText;
      row.appendChild(state);

      var label = document.createElement('span');
      label.className = 'ws-recent__main';
      label.textContent = (job.kind === 'FILE_ENCRYPT' ? '加密' : '解密') + ' · ' +
        ((job.result && job.result.fileName) || '—');
      row.appendChild(label);

      var viewBtn = document.createElement('button');
      viewBtn.type = 'button';
      viewBtn.className = 'btn btn-sm btn-outline-secondary';
      viewBtn.textContent = '查看';
      viewBtn.addEventListener('click', function () { renderJobView(job); });
      row.appendChild(viewBtn);
      if (job.state === 'SUCCEEDED' && job.result && job.result.revealable !== false) {
        var revealBtn = document.createElement('button');
        revealBtn.type = 'button';
        revealBtn.className = 'btn btn-sm btn-outline-success';
        revealBtn.textContent = '定位';
        revealBtn.addEventListener('click', async function () {
          try {
            await WS.api('POST', '/api/reveal', { jobId: job.id });
          } catch (err) {
            WS.banner(err.message || '定位失败。', 'danger', 5000);
          }
        });
        row.appendChild(revealBtn);
      }
      list.appendChild(row);
    });
  }

  /* ================================================================== */
  /* 文本卡                                                              */
  /* ================================================================== */

  function bindTextCard() {
    var input = $('text-input');
    var counter = $('text-bytes');
    if (input && counter) {
      input.addEventListener('input', function () {
        var bytes = WS.utf8Bytes(input.value);
        counter.textContent = WS.fmtBytes(bytes) + ' / 上限 1 MB';
        counter.className = 'form-text ' + (bytes > MAX_TEXT_BYTES ? 'text-danger fw-semibold' : '');
      });
    }
    var btnEnc = $('btn-text-encrypt');
    if (btnEnc) btnEnc.addEventListener('click', textEncrypt);
    var btnDec = $('btn-text-decrypt');
    if (btnDec) btnDec.addEventListener('click', textDecrypt);
    var btnCopy = $('btn-text-copy');
    if (btnCopy) btnCopy.addEventListener('click', async function () {
      var out = $('text-output');
      if (out && out.value) await WS.copyWithFeedback(out.value, '密文/明文已复制');
    });
    var btnClear = $('btn-text-clear');
    if (btnClear) btnClear.addEventListener('click', function () {
      if (input) input.value = '';
      var out = $('text-output');
      if (out) { out.value = ''; out.hidden = true; }
      var counter2 = $('text-bytes');
      if (counter2) counter2.textContent = '0 B / 上限 1 MB';
      var errEl = $('text-error');
      if (errEl) errEl.textContent = '';
      var panel = $('text-signer-panel');
      if (panel) panel.hidden = true;
      WS.announce('文本输入与结果已清空。');
    });
  }

  function textByteOk() {
    var input = $('text-input');
    var bytes = WS.utf8Bytes(input ? input.value : '');
    if (bytes > MAX_TEXT_BYTES) {
      WS.banner('文本超过单次 1 MB 上限。请分段处理，或改用文件加密。', 'danger', 6000);
      WS.announce('文本超过单次 1 MB 上限。');
      return false;
    }
    return true;
  }

  async function textEncrypt() {
    var errEl = $('text-error');
    errEl.textContent = '';
    var input = $('text-input');
    if (!input || !input.value) {
      WS.banner('请先输入要加密的文本。', 'warning', 4000);
      return;
    }
    if (!textByteOk()) return;
    var recipient = $('text-recipient') ? $('text-recipient').value : '';
    var signer = $('text-signer') ? $('text-signer').value : '';
    if (!recipient || !signer) {
      WS.banner('请选择接收方与签名者。', 'warning', 4000);
      return;
    }
    try {
      var res = await WS.api('POST', '/api/text/encrypt', {
        text: input.value, recipientKeyId: recipient, signerKeyId: signer
      });
      showTextOutput(res.text, '加密结果（发给对方；对方用私钥解密）');
      WS.announce('文本加密完成。');
    } catch (err) {
      WS.renderError(errEl, err); // 失败保留用户输入
    }
  }

  async function textDecrypt() {
    var errEl = $('text-error');
    errEl.textContent = '';
    var panel = $('text-signer-panel');
    if (panel) panel.hidden = true;
    var input = $('text-input');
    if (!input || !input.value.trim()) {
      WS.banner('请先粘贴要解密的密文。', 'warning', 4000);
      return;
    }
    if (!textByteOk()) return;
    try {
      var res = await WS.api('POST', '/api/text/decrypt', { text: input.value });
      showTextOutput(res.text, '解密结果（原文）');
      WS.announce('文本解密完成。');
    } catch (err) {
      if (err && err.code === 'signer_untrusted' && err.data) {
        renderTextSignerPanel(err.data, function () { textDecrypt(); }, false);
        return;
      }
      if (err && err.code === 'not_container') {
        WS.renderError(errEl, {
          code: err.code,
          title: '这看起来不是本工具的密文',
          message: err.message,
          cause: err.cause,
          next: ['确认粘贴的是完整密文', '改用文件解密'],
          detail: err.detail
        });
        return;
      }
      WS.renderError(errEl, err); // 失败保留用户输入
    }
  }

  /** 文本解密遇到未知签名者：显示指纹 + 导入（走 /api/keys/import 的 pem）。 */
  function renderTextSignerPanel(data, retryFn, isFile) {
    var panel = $('text-signer-panel');
    var errEl = $('text-error');
    if (errEl) errEl.textContent = '';
    if (!panel) return;
    panel.hidden = false;
    $('text-signer-fingerprint').textContent = data.fingerprint || '—';
    var importBtn = $('btn-text-import-signer');
    // 清理旧监听
    var newBtn = importBtn.cloneNode(true);
    importBtn.parentNode.replaceChild(newBtn, importBtn);
    newBtn.addEventListener('click', function () {
      WS.confirmAction({
        title: '导入并信任此签名者？',
        lines: [
          '请先通过可信渠道核对指纹：',
          '指纹：' + (data.fingerprint || '—'),
          '导入后此人成为“已信任”联系人；随后会自动重试解密。',
          '注意：签名验证通过只证明对方持有私钥，不等于身份认证。'
        ],
        confirmLabel: '指纹一致，导入并信任',
        onConfirm: async function () {
          try {
            await WS.api('POST', '/api/keys/import', {
              pem: data.signerPubPem,
              alias: '未知签名者 ' + (data.fingerprint ? String(data.fingerprint).replace(/\s+/g, '').slice(0, 8) : ''),
              confirmFingerprint: data.fingerprint,
              confirmPlaintextPrivate: false
            });
            WS.banner('已导入并信任签名者。', 'success', 4000);
            panel.hidden = true;
            await loadKeys();
            if (retryFn) retryFn();
          } catch (err2) {
            WS.banner(err2.message || '导入失败。', 'danger', 6000);
          }
        }
      });
    });
    if (isFile) {
      // 文件场景理论上走 import-signer；此处兜底提示
      var hint = $('text-signer-hint');
      if (hint) hint.textContent = '请回到上方文件卡片使用“核对指纹并导入信任”。';
    }
  }

  function showTextOutput(text, label) {
    var out = $('text-output');
    if (!out) return;
    out.value = text || '';
    out.hidden = false;
    var note = $('text-result-note');
    if (note) note.textContent = label || '';
    out.focus();
    out.select();
  }

  /* ================================================================== */
  /* 锁定遮罩                                                            */
  /* ================================================================== */

  function bindLockOverlay() {
    var unlockBtn = $('unlock-submit');
    if (unlockBtn) unlockBtn.addEventListener('click', doUnlock);
    var unlockForm = $('unlock-form');
    if (unlockForm) unlockForm.addEventListener('submit', function (e) {
      e.preventDefault();
      doUnlock();
    });
    var clearBtn = $('lock-clear-btn');
    if (clearBtn) clearBtn.addEventListener('click', function () {
      clearSensitiveUi();
      WS.banner('页面上的文本与结果已清空。', 'success', 4000);
    });
    var pw = $('unlock-password');
    if (pw) pw.addEventListener('keyup', function (e) {
      if (e.getModifierState && e.getModifierState('CapsLock')) {
        showCapsHint(true);
      } else {
        showCapsHint(false);
      }
    });
    var toggle = $('unlock-toggle');
    if (toggle && pw) toggle.addEventListener('click', function () {
      var showing = pw.type === 'text';
      pw.type = showing ? 'password' : 'text';
      toggle.textContent = showing ? '显示' : '隐藏';
      toggle.setAttribute('aria-pressed', showing ? 'false' : 'true');
    });
  }

  async function doUnlock() {
    var pw = $('unlock-password');
    var errEl = $('unlock-error');
    errEl.textContent = '';
    if (!pw || !pw.value) {
      errEl.textContent = '请输入主口令。';
      return;
    }
    try {
      await WS.api('POST', '/api/vault/unlock', { password: pw.value });
      pw.value = '';
      WS.banner('解锁成功。', 'success', 3000);
      var status = await WS.refreshVaultStatus();
      if (status) applyVaultStatus(status);
    } catch (err) {
      // 契约：不区分“口令错”与“文件损坏”，统一两步文案
      errEl.textContent = '无法解锁。请检查大小写和输入法后重试。' +
        '如果确认口令无误，密钥库可能已损坏，可到“密钥与信任”页从备份恢复。';
      WS.announce('解锁失败。');
    }
  }

  function showCapsHint(on) {
    var hint = $('caps-hint');
    if (hint) hint.hidden = !on;
  }

  function showLockOverlay() {
    var overlay = $('lock-overlay');
    if (!overlay) return;
    overlay.hidden = false;
    var title = $('lock-title');
    var msg = $('lock-message');
    var initLink = $('lock-init-link');
    var recoverLink = $('lock-recover-link');
    var unlockWrap = $('unlock-form-wrap');
    if (initLink) initLink.hidden = true;
    if (recoverLink) recoverLink.hidden = true;
    if (unlockWrap) unlockWrap.hidden = false;

    if (state.fileState === 'MISSING') {
      if (title) title.textContent = '还没有初始化密钥库';
      if (msg) msg.textContent = '首次使用需要设置主口令并生成“我的密钥”。';
      if (initLink) initLink.hidden = false;
      if (unlockWrap) unlockWrap.hidden = true;
    } else if (state.fileState === 'CORRUPT' || state.fileState === 'BACKUP_ONLY' ||
               state.fileState === 'NEWER_VERSION' || state.fileState === 'IO_ERROR') {
      if (title) title.textContent = '密钥库文件有问题';
      if (msg) msg.textContent = state.fileState === 'BACKUP_ONLY'
        ? '主密钥库不存在，但找到一份备份。请从备份恢复，不能直接新建。'
        : (state.fileState === 'NEWER_VERSION'
          ? '密钥库版本高于当前应用支持，请升级应用；应用不会覆盖它。'
          : '密钥库文件无法读取，应用没有初始化它。');
      if (recoverLink) recoverLink.hidden = false;
      if (unlockWrap) unlockWrap.hidden = state.fileState !== 'IO_ERROR';
    } else {
      if (title) title.textContent = '密钥库已锁定';
      if (msg) msg.textContent = '输入主口令解锁后才能继续。锁定不等于屏幕内容安全；如需隐藏页面内容，请点击“立即清空”。';
    }
    var pw = $('unlock-password');
    if (pw) pw.focus();
  }

  function hideLockOverlay() {
    var overlay = $('lock-overlay');
    if (overlay) overlay.hidden = true;
  }

  /** 清空敏感 DOM（文本、结果、预览）。 */
  function clearSensitiveUi() {
    var input = $('text-input');
    if (input) input.value = '';
    var out = $('text-output');
    if (out) { out.value = ''; out.hidden = true; }
    var jobResult = $('job-result');
    if (jobResult) jobResult.textContent = '';
    var jobError = $('job-error');
    if (jobError) jobError.textContent = '';
    var fileErr = $('file-error');
    if (fileErr) fileErr.textContent = '';
    var preview = $('file-preview');
    if (preview) preview.hidden = true;
    var inspect = $('inspect-card');
    if (inspect) inspect.hidden = true;
    var counter = $('text-bytes');
    if (counter) counter.textContent = '0 B / 上限 1 MB';
  }

  /* ================================================================== */
  /* 首次向导（init.html）                                                */
  /* ================================================================== */

  var wizard = {
    step: 1,
    totalSteps: 4,
    initialized: false,
    ownKey: null,
    ciphertext: null,
    selfTestPassed: false
  };

  function initWizard() {
    var prevBtn = $('wizard-prev');
    var nextBtn = $('wizard-next');
    if (prevBtn) prevBtn.addEventListener('click', function () { wizardGo(wizard.step - 1); });
    if (nextBtn) nextBtn.addEventListener('click', wizardNext);

    // 防止表单回车意外提交（提交由按钮触发）
    var pwForm = $('init-password-form');
    if (pwForm) pwForm.addEventListener('submit', function (e) {
      e.preventDefault();
      wizardSubmitPassword();
    });

    // 第 2 步：口令交互
    var pw = $('init-password');
    var pw2 = $('init-password-confirm');
    var toggle = $('init-toggle-password');
    if (toggle) toggle.addEventListener('click', function () {
      var showing = pw.type === 'text';
      pw.type = showing ? 'password' : 'text';
      if (pw2) pw2.type = pw.type;
      toggle.textContent = showing ? '显示' : '隐藏';
      toggle.setAttribute('aria-pressed', showing ? 'false' : 'true');
    });
    if (pw) {
      pw.addEventListener('input', updateStrength);
      pw.addEventListener('keyup', function (e) {
        if (e.getModifierState) showCapsHint2(e.getModifierState('CapsLock'));
      });
      pw.addEventListener('keydown', function (e) {
        if (e.getModifierState) showCapsHint2(e.getModifierState('CapsLock'));
      });
    }

    // 第 3 步：生成密钥
    var genBtn = $('init-generate');
    if (genBtn) genBtn.addEventListener('click', wizardGenerateKey);

    // 第 4 步：自测
    var selfTestBtn = $('init-selftest');
    if (selfTestBtn) selfTestBtn.addEventListener('click', wizardSelfTest);
    var finishBtn = $('init-finish');
    if (finishBtn) finishBtn.addEventListener('click', function () {
      window.location.href = '/';
    });

    wizardGo(1);
  }

  function showCapsHint2(on) {
    var hint = $('init-caps-hint');
    if (hint) hint.hidden = !on;
  }

  function updateStrength() {
    var pw = $('init-password');
    var hint = $('init-strength');
    if (!pw || !hint) return;
    var len = pw.value.length;
    var text;
    var cls;
    if (len === 0) { text = '请输入主口令（10–1024 个字符，建议长短语）。'; cls = 'form-text'; }
    else if (len < 10) { text = '太短：至少 10 个字符。'; cls = 'form-text text-danger'; }
    else if (len < 16) { text = '强度：一般。更长的短语更难被猜出。'; cls = 'form-text text-warning'; }
    else { text = '强度：良好。'; cls = 'form-text text-success'; }
    hint.textContent = text;
    hint.className = cls;
  }

  function wizardGo(step) {
    if (step < 1 || step > wizard.totalSteps) return;
    wizard.step = step;
    for (var i = 1; i <= wizard.totalSteps; i++) {
      var section = $('wizard-step-' + i);
      if (section) section.hidden = (i !== step);
      var indicator = $('wizard-indicator-' + i);
      if (indicator) {
        if (i === step) indicator.setAttribute('aria-current', 'step');
        else indicator.removeAttribute('aria-current');
        if (i < step) indicator.classList.add('ws-step-done');
        else indicator.classList.remove('ws-step-done');
      }
    }
    var prev = $('wizard-prev');
    var next = $('wizard-next');
    if (prev) prev.hidden = step === 1;
    if (next) {
      // “下一步”只在第 1 步显示（其余步骤由各自的动作按钮推进）
      next.hidden = step !== 1;
      next.textContent = step === 1 ? '开始设置' : '下一步';
    }
    var focusTarget = $('wizard-step-' + step);
    if (focusTarget) {
      var heading = focusTarget.querySelector('h1, h2');
      if (heading) {
        heading.setAttribute('tabindex', '-1');
        heading.focus();
      }
    }
  }

  function wizardNext() {
    if (wizard.step === 1) wizardGo(2);
  }

  async function wizardSubmitPassword() {
    var pw = $('init-password');
    var pw2 = $('init-password-confirm');
    var errEl = $('init-password-error');
    errEl.textContent = '';
    if (!pw || pw.value.length < 10 || pw.value.length > 1024) {
      errEl.textContent = '主口令长度需在 10–1024 个字符之间。';
      return;
    }
    if (!pw2 || pw.value !== pw2.value) {
      errEl.textContent = '两次输入不一致，请检查。';
      return;
    }
    try {
      await WS.api('POST', '/api/vault/init', { password: pw.value, confirm: pw2.value });
      pw.value = '';
      if (pw2) pw2.value = '';
      wizard.initialized = true;
      updateChecklist();
      wizardGo(3);
    } catch (err) {
      errEl.textContent = err.message || '初始化失败。';
      if (err.code === 'vault_exists' || err.status === 409) {
        errEl.textContent += ' 密钥库已存在，请返回首页解锁。';
      }
    }
  }

  async function wizardGenerateKey() {
    var aliasInput = $('init-alias');
    var errEl = $('init-generate-error');
    errEl.textContent = '';
    var alias = aliasInput && aliasInput.value.trim() ? aliasInput.value.trim() : '我的密钥';
    try {
      var key = await WS.api('POST', '/api/keys/generate', { alias: alias });
      wizard.ownKey = key;
      var okEl = $('init-generate-ok');
      okEl.hidden = false;
      okEl.textContent = '已生成密钥“' + key.alias + '”，短指纹：' + (key.shortFingerprint || '—') +
        '。私钥已用主口令加密保存在本机密钥库中。';
      var nextBtn = $('init-to-step4');
      if (nextBtn) nextBtn.hidden = false;
      updateChecklist();
    } catch (err) {
      errEl.textContent = err.message || '生成失败。';
    }
  }

  async function wizardSelfTest() {
    var errEl = $('init-selftest-error');
    errEl.textContent = '';
    var sample = $('init-sample-text');
    if (!wizard.ownKey) {
      errEl.textContent = '请先生成“我的密钥”。';
      return;
    }
    try {
      var enc = await WS.api('POST', '/api/text/encrypt', {
        text: sample.value,
        recipientKeyId: wizard.ownKey.keyId,
        signerKeyId: wizard.ownKey.keyId
      });
      wizard.ciphertext = enc.text;
      var dec = await WS.api('POST', '/api/text/decrypt', { text: enc.text });
      var passed = dec.text === sample.value;
      wizard.selfTestPassed = passed;
      var okEl = $('init-selftest-ok');
      okEl.hidden = false;
      if (passed) {
        okEl.className = 'alert alert-success';
        okEl.textContent = '自测通过：示例文本加密后又能完整解密回原文。加解密链路正常。';
      } else {
        okEl.className = 'alert alert-danger';
        okEl.textContent = '自测未通过：解密结果与原文不一致。请反馈此问题。';
      }
      var finishBtn = $('init-finish');
      if (finishBtn) finishBtn.hidden = !passed;
      updateChecklist();
    } catch (err) {
      errEl.textContent = err.message || '自测失败。';
    }
  }

  function updateChecklist() {
    var c1 = $('check-password');
    var c2 = $('check-key');
    var c3 = $('check-selftest');
    // 勾选图标由 CSS 按 data-done 绘制，这里只写文案与状态
    function mark(el, done, doneText, todoText) {
      if (!el) return;
      el.dataset.done = done ? 'true' : 'false';
      el.textContent = done ? doneText : todoText;
    }
    mark(c1, wizard.initialized, '已设置主口令', '尚未设置主口令');
    mark(c2, !!wizard.ownKey, '已生成“我的密钥”', '尚未生成密钥');
    mark(c3, wizard.selfTestPassed, '自测通过', '自测未通过');
  }

  /* ================================================================== */
  /* 小工具                                                              */
  /* ================================================================== */

  function show(el) { if (el) el.hidden = false; }
  function hide(el) { if (el) el.hidden = true; }

  // 向导第 2 步的“提交”按钮（在模板中绑定到 wizardSubmitPassword 的包装）
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (t && t.id === 'init-submit-password') {
      wizardSubmitPassword();
    }
    if (t && t.id === 'init-to-step4') {
      wizardGo(4);
    }
  });
})();
