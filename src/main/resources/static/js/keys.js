/* websm2 密钥与信任页脚本（keys.js）
 *
 * 职责：密钥列表/搜索/筛选、详情面板（重命名/备注/删除/信任/撤销）、
 * 分享公钥、导入（粘贴 PEM 或 .pub/.smpair 文件，指纹确认）、
 * 导出（公钥 + 高级导出私钥/成对，二次确认）、备份/恢复、设置/关于/诊断。
 *
 * 约束：零浏览器持久化；CSP 无内联脚本/事件；textContent 渲染。
 */
(function () {
  'use strict';

  var WS = window.WS;

  var state = {
    keys: [],
    selectedKeyId: null,
    query: '',
    filter: 'ALL', // ALL | OWN | CONTACT | UNVERIFIED
    restoreDialogId: null,
    restorePreview: null
  };

  function $(id) { return document.getElementById(id); }

  function boot() {
    WS.initHeader();
    if (!$('keys-page')) return;
    bindListControls();
    bindExportCards();
    bindImport();
    bindBackupRestore();
    bindSettings();
    bindLockedBanner();
    WS.initHelpPage();
    refreshAll();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }

  async function refreshAll() {
    var status = await WS.refreshVaultStatus();
    applyLockState(status);
    if (status && status.sessionState === 'UNLOCKED') {
      await loadKeys();
    }
    refreshAppInfo();
  }

  /* ================================================================== */
  /* 锁定状态                                                            */
  /* ================================================================== */

  function bindLockedBanner() {
    var btn = $('locked-unlock-submit');
    if (btn) btn.addEventListener('click', doInlineUnlock);
    var form = $('locked-unlock-form');
    if (form) form.addEventListener('submit', function (e) {
      e.preventDefault();
      doInlineUnlock();
    });
    document.addEventListener('ws:vault-status', function (ev) {
      applyLockState(ev.detail);
      if (ev.detail && ev.detail.sessionState === 'UNLOCKED') loadKeys();
    });
  }

  function applyLockState(status) {
    var banner = $('keys-locked-banner');
    if (!banner) return;
    var unlocked = status && status.sessionState === 'UNLOCKED';
    banner.hidden = !!unlocked;
    if (!unlocked && status) {
      var msg = $('keys-locked-message');
      if (msg) {
        msg.textContent = status.sessionState === 'UNINITIALIZED'
          ? '密钥库尚未初始化。请先到首页完成首次设置。'
          : '密钥库已锁定。输入主口令解锁后才能管理密钥。';
      }
      var initLink = $('keys-init-link');
      if (initLink) initLink.hidden = !(status.sessionState === 'UNINITIALIZED');
    }
    var main = $('keys-main');
    if (main) {
      WS.qsa('button, input, select, textarea', main).forEach(function (el) {
        if (el.closest('#keys-locked-banner')) return;
        el.disabled = !unlocked;
      });
    }
  }

  async function doInlineUnlock() {
    var pw = $('locked-unlock-password');
    var errEl = $('keys-locked-error');
    errEl.textContent = '';
    if (!pw || !pw.value) { errEl.textContent = '请输入主口令。'; return; }
    try {
      await WS.api('POST', '/api/vault/unlock', { password: pw.value });
      pw.value = '';
      WS.banner('解锁成功。', 'success', 3000);
      var status = await WS.refreshVaultStatus();
      applyLockState(status);
      await loadKeys();
    } catch (err) {
      errEl.textContent = '无法解锁。请检查大小写和输入法后重试。如果确认口令无误，密钥库可能已损坏，可从备份恢复。';
    }
  }

  /* ================================================================== */
  /* 密钥列表                                                            */
  /* ================================================================== */

  function bindListControls() {
    var search = $('keys-search');
    if (search) search.addEventListener('input', function () {
      state.query = search.value.trim().toLowerCase();
      renderList();
    });
    var filter = $('keys-filter');
    if (filter) filter.addEventListener('change', function () {
      state.filter = filter.value;
      renderList();
    });
    var genBtn = $('keys-generate');
    if (genBtn) genBtn.addEventListener('click', generateKey);
    var emptyGen = $('keys-empty-generate');
    if (emptyGen) emptyGen.addEventListener('click', generateKey);
  }

  async function loadKeys() {
    try {
      var res = await WS.api('GET', '/api/keys');
      state.keys = (res && res.items) || [];
    } catch (err) {
      state.keys = [];
      if (err && err.status === 423) {
        var status = await WS.refreshVaultStatus();
        applyLockState(status);
        return;
      }
      WS.banner(err.message || '读取密钥列表失败。', 'danger', 5000);
    }
    renderList();
  }

  function trustLabel(trust) {
    return { OWN: '含私钥', TRUSTED: '已信任', UNVERIFIED: '未验证' }[trust] || trust;
  }
  function typeLabel(type) {
    return type === 'KEYPAIR' ? '密钥对' : '联系人公钥';
  }

  function filteredKeys() {
    return state.keys.filter(function (k) {
      if (state.filter === 'OWN' && !(k.trust === 'OWN')) return false;
      if (state.filter === 'CONTACT' && k.type !== 'PUBLIC') return false;
      if (state.filter === 'UNVERIFIED' && k.trust !== 'UNVERIFIED') return false;
      if (state.query) {
        var hay = (k.alias + ' ' + (k.fingerprint || '') + ' ' + (k.shortFingerprint || '') + ' ' + (k.keyId || '')).toLowerCase();
        if (hay.indexOf(state.query) < 0) return false;
      }
      return true;
    });
  }

  function renderList() {
    var list = $('keys-list');
    var empty = $('keys-empty');
    var countEl = $('keys-count');
    if (!list) return;
    list.textContent = '';
    var items = filteredKeys();
    if (countEl) countEl.textContent = '共 ' + state.keys.length + ' 条，显示 ' + items.length + ' 条';

    if (!state.keys.length) {
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;
    if (!items.length) {
      var none = document.createElement('p');
      none.className = 'ws-muted-note';
      none.textContent = '没有符合搜索/筛选条件的密钥。';
      list.appendChild(none);
      return;
    }

    items.forEach(function (k) {
      var row = document.createElement('button');
      row.type = 'button';
      row.className = 'ws-key-row';
      if (k.keyId === state.selectedKeyId) row.setAttribute('aria-selected', 'true');

      var left = document.createElement('span');
      left.className = 'ws-key-row__main';
      var alias = document.createElement('strong');
      alias.className = 'ws-key-row__alias';
      alias.textContent = k.alias;
      left.appendChild(alias);
      var trust = document.createElement('span');
      trust.className = 'badge ws-trust-badge';
      trust.dataset.trust = k.trust;
      trust.textContent = trustLabel(k.trust);
      left.appendChild(trust);
      var type = document.createElement('span');
      type.className = 'ws-key-row__type';
      type.textContent = typeLabel(k.type);
      left.appendChild(type);

      var right = document.createElement('span');
      right.className = 'ws-key-row__fp';
      right.textContent = k.shortFingerprint || '';
      row.appendChild(left);
      row.appendChild(right);

      row.addEventListener('click', function () {
        state.selectedKeyId = k.keyId;
        renderList();
        renderDetail(k);
      });
      list.appendChild(row);
    });
  }

  async function generateKey() {
    var aliasInput = $('keys-new-alias');
    var alias = aliasInput && aliasInput.value.trim() ? aliasInput.value.trim() : undefined;
    try {
      var key = await WS.api('POST', '/api/keys/generate', alias ? { alias: alias } : {});
      WS.banner('已生成密钥“' + key.alias + '”。', 'success', 4000);
      if (aliasInput) aliasInput.value = '';
      await loadKeys();
      state.selectedKeyId = key.keyId;
      renderList();
      renderDetail(key);
    } catch (err) {
      WS.banner(err.message || '生成失败。', 'danger', 6000);
    }
  }

  /* ================================================================== */
  /* 详情面板                                                            */
  /* ================================================================== */

  function selectedKey() {
    return state.keys.filter(function (k) { return k.keyId === state.selectedKeyId; })[0] || null;
  }

  function renderDetail(k) {
    var panel = $('key-detail');
    if (!panel) return;
    panel.hidden = false;
    panel.textContent = '';
    var emptyHint = $('key-detail-empty-hint');
    if (emptyHint) emptyHint.hidden = true;

    var heading = document.createElement('h3');
    heading.className = 'h5';
    heading.textContent = k.alias;
    panel.appendChild(heading);

    var meta = document.createElement('dl');
    meta.className = 'row mb-3';
    var rows = [
      ['类型', typeLabel(k.type)],
      ['信任状态', trustLabel(k.trust)],
      ['用途', (k.usage && k.usage.length ? k.usage.join('、') : '—') +
        '（签名=证明是你发的；发送/接收=加解密；验签=核对对方）'],
      ['短指纹', k.shortFingerprint || '—'],
      ['创建时间', WS.fmtDateTime(k.createdAt)],
      ['更新时间', WS.fmtDateTime(k.updatedAt)],
      ['备注', k.note || '（无）']
    ];
    rows.forEach(function (pair) {
      var dt = document.createElement('dt');
      dt.className = 'col-sm-4 col-5';
      dt.textContent = pair[0];
      var dd = document.createElement('dd');
      dd.className = 'col-sm-8 col-7';
      dd.textContent = pair[1];
      meta.appendChild(dt);
      meta.appendChild(dd);
    });
    panel.appendChild(meta);

    // 完整分组指纹（可复制）
    var fpWrap = document.createElement('div');
    fpWrap.className = 'mb-3';
    var fpLabel = document.createElement('div');
    fpLabel.className = 'ws-muted-note mb-1';
    fpLabel.textContent = '完整指纹（核对身份用；验签通过不等于身份认证）：';
    fpWrap.appendChild(fpLabel);
    var fp = document.createElement('div');
    fp.className = 'ws-fingerprint-grouped mb-2';
    fp.textContent = k.fingerprint || k.keyId || '—';
    fpWrap.appendChild(fp);
    var copyFp = document.createElement('button');
    copyFp.type = 'button';
    copyFp.className = 'btn btn-sm btn-outline-secondary';
    copyFp.textContent = '复制完整指纹';
    copyFp.addEventListener('click', function () {
      WS.copyWithFeedback(k.fingerprint || k.keyId, '完整指纹已复制');
    });
    fpWrap.appendChild(copyFp);
    panel.appendChild(fpWrap);

    // 重命名 / 备注
    var metaForm = document.createElement('form');
    metaForm.className = 'row g-2 mb-3';
    metaForm.addEventListener('submit', function (e) {
      e.preventDefault();
      saveMeta(k);
    });
    var aliasCol = document.createElement('div');
    aliasCol.className = 'col-12';
    aliasCol.appendChild(labelFor('detail-alias', '别名（1–64 字符，不能与他人重复）'));
    var aliasInput = document.createElement('input');
    aliasInput.type = 'text';
    aliasInput.className = 'form-control';
    aliasInput.id = 'detail-alias';
    aliasInput.value = k.alias || '';
    aliasInput.maxLength = 64;
    aliasCol.appendChild(aliasInput);
    var noteCol = document.createElement('div');
    noteCol.className = 'col-12';
    noteCol.appendChild(labelFor('detail-note', '备注（最多 256 字符）'));
    var noteInput = document.createElement('textarea');
    noteInput.className = 'form-control';
    noteInput.id = 'detail-note';
    noteInput.rows = 2;
    noteInput.value = k.note || '';
    noteInput.maxLength = 256;
    noteCol.appendChild(noteInput);
    var saveCol = document.createElement('div');
    saveCol.className = 'col-12';
    var saveBtn = document.createElement('button');
    saveBtn.type = 'submit';
    saveBtn.className = 'btn btn-sm btn-primary';
    saveBtn.textContent = '保存别名/备注';
    saveCol.appendChild(saveBtn);
    metaForm.appendChild(aliasCol);
    metaForm.appendChild(noteCol);
    metaForm.appendChild(saveCol);
    panel.appendChild(metaForm);

    // 操作按钮区
    var actions = document.createElement('div');
    actions.className = 'd-flex flex-wrap gap-2 mb-3';

    // 信任 / 撤销信任
    if (k.trust === 'UNVERIFIED') {
      actions.appendChild(actionButton('确认指纹并信任', 'btn-outline-primary', function () {
        trustKey(k);
      }));
    }
    if (k.type === 'PUBLIC' && k.trust === 'TRUSTED') {
      actions.appendChild(actionButton('撤销信任', 'btn-outline-warning', function () {
        untrustKey(k);
      }));
    }

    // 分享公钥
    if (k.type === 'PUBLIC' || k.type === 'KEYPAIR') {
      actions.appendChild(actionButton('复制发给对方的说明', 'btn-outline-secondary', function () {
        shareMessage(k);
      }));
      actions.appendChild(actionButton('导出公钥（.pub）', 'btn-outline-success', function () {
        exportKey(k, 'pub-pem', 'KEY_EXPORT_PUB', false);
      }));
    }

    // 删除
    actions.appendChild(actionButton('删除…', 'btn-outline-danger', function () {
      deleteKey(k);
    }));
    panel.appendChild(actions);

    // 高级导出（折叠）
    var details = document.createElement('details');
    details.className = 'ws-tech-details';
    var summary = document.createElement('summary');
    summary.textContent = '高级导出（明文私钥，谨慎使用）';
    details.appendChild(summary);
    var advWrap = document.createElement('div');
    advWrap.className = 'mt-2';
    var warn = document.createElement('p');
    warn.className = 'text-danger';
    warn.textContent = '即将导出明文私钥。任何拿到文件的人都能冒充你。只保存到受控目录。';
    advWrap.appendChild(warn);
    if (k.hasPrivateKey) {
      advWrap.appendChild(actionButton('导出私钥（.key）', 'btn-outline-danger', function () {
        exportKey(k, 'p8-pem', 'KEY_EXPORT_PRIVATE', true);
      }));
      advWrap.appendChild(document.createTextNode(' '));
      advWrap.appendChild(actionButton('导出成对（.smpair）', 'btn-outline-danger', function () {
        exportKey(k, 'pair-pem', 'KEY_EXPORT_PAIR', true);
      }));
    } else {
      var noPriv = document.createElement('p');
      noPriv.className = 'ws-muted-note mb-0';
      noPriv.textContent = '此记录没有私钥，无法导出私钥类文件。';
      advWrap.appendChild(noPriv);
    }
    details.appendChild(advWrap);
    panel.appendChild(details);
  }

  function labelFor(forId, text) {
    var l = document.createElement('label');
    l.className = 'form-label';
    l.setAttribute('for', forId);
    l.textContent = text;
    return l;
  }

  function actionButton(label, cls, onClick) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-sm ' + cls;
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  async function saveMeta(k) {
    var alias = $('detail-alias') ? $('detail-alias').value.trim() : k.alias;
    var note = $('detail-note') ? $('detail-note').value : (k.note || '');
    try {
      var updated = await WS.api('PATCH', '/api/keys/' + encodeURIComponent(k.keyId), { alias: alias, note: note });
      WS.banner('已保存。', 'success', 3000);
      await loadKeys();
      renderDetail(updated || Object.assign({}, k, { alias: alias, note: note }));
    } catch (err) {
      if (err && err.code === 'key_alias_conflict') {
        WS.banner('别名已存在（不区分大小写），请换一个。', 'warning', 6000);
      } else {
        WS.banner(err.message || '保存失败。', 'danger', 5000);
      }
    }
  }

  function trustKey(k) {
    WS.confirmAction({
      title: '信任这把密钥？',
      lines: [
        '请核对完整指纹与对方提供的一致：',
        '指纹：' + (k.fingerprint || k.keyId || '—'),
        '信任后，此人可用于验签，你加密给他的文件他能解密。',
        '注意：签名验证通过只证明对方持有私钥，不等于法律身份认证。'
      ],
      confirmLabel: '指纹一致，信任',
      onConfirm: async function () {
        try {
          var updated = await WS.api('POST', '/api/keys/' + encodeURIComponent(k.keyId) + '/trust', {
            trusted: true,
            fingerprint: k.fingerprint || k.keyId
          });
          WS.banner('已信任。', 'success', 3000);
          await loadKeys();
          renderDetail(updated || k);
        } catch (err) {
          WS.banner(err.message || '信任失败。', 'danger', 5000);
        }
      }
    });
  }

  function untrustKey(k) {
    WS.confirmAction({
      title: '撤销对这把公钥的信任？',
      lines: [
        '撤销后，此人签名的文件将再次被视为“未知签名者”，无法直接解密。',
        '公钥记录本身仍保留在密钥库中。'
      ],
      confirmLabel: '撤销信任',
      danger: true,
      onConfirm: async function () {
        try {
          await WS.api('POST', '/api/keys/' + encodeURIComponent(k.keyId) + '/trust', { trusted: false });
          WS.banner('已撤销信任。', 'success', 3000);
          await loadKeys();
          var fresh = selectedKey();
          if (fresh) renderDetail(fresh);
        } catch (err) {
          WS.banner(err.message || '撤销失败。', 'danger', 5000);
        }
      }
    });
  }

  function deleteKey(k) {
    WS.confirmAction({
      title: '删除“' + k.alias + '”？',
      lines: [
        '删除后，用这把密钥加密的文件可能无法解密，别人用它验签也会失败；不可撤销。',
        k.hasPrivateKey ? '这是含私钥的记录：删除前建议先导出备份（高级导出）。' : '',
        '确定要删除吗？'
      ].filter(function (s) { return s; }),
      confirmLabel: '删除',
      danger: true,
      requireCheckbox: { label: '我已知悉删除后果，仍要删除' },
      onConfirm: async function () {
        try {
          await WS.api('DELETE', '/api/keys/' + encodeURIComponent(k.keyId), { confirm: true });
          WS.banner('已删除。', 'success', 3000);
          state.selectedKeyId = null;
          var panel = $('key-detail');
          if (panel) { panel.hidden = true; panel.textContent = ''; }
          var hint = $('key-detail-empty-hint');
          if (hint) hint.hidden = false;
          await loadKeys();
        } catch (err) {
          WS.banner(err.message || '删除失败。', 'danger', 5000);
        }
      }
    });
  }

  /** 复制“发给对方的一段说明”。 */
  async function shareMessage(k) {
    var text = '你好，这是我的 websm2 公钥（用于给我发送加密文件）。\n' +
      '别名：' + k.alias + '\n' +
      '指纹（请核对）：' + (k.fingerprint || k.keyId || '') + '\n' +
      '请在“密钥与信任 → 导入”中粘贴下面导出的 .pub 文件内容或公钥文本，核对指纹后导入。';
    await WS.copyWithFeedback(text, '分享说明已复制');
  }

  /* ================================================================== */
  /* 导出                                                                */
  /* ================================================================== */

  /**
   * 导出密钥。
   * format: pub-pem | p8-pem | pair-pem
   * purpose: 保存对话框用途
   * plaintext: 是否明文私钥（需要二次确认 + confirmPlaintextPrivate）
   */
  function exportKey(k, format, purpose, plaintext) {
    var doExport = async function (dialogId) {
      try {
        var body = { format: format, dialogId: dialogId };
        if (plaintext) body.confirmPlaintextPrivate = true;
        var res = await WS.api('POST', '/api/keys/' + encodeURIComponent(k.keyId) + '/export', body);
        WS.banner('已导出：' + (res.fileName || '完成') + '。导出后不留临时副本；请注意目标目录权限。', 'success', 8000);
      } catch (err) {
        WS.banner(err.message || '导出失败。', 'danger', 6000);
      }
    };

    var startSaveDialog = async function () {
      try {
        var extMap = { 'pub-pem': 'pub', 'p8-pem': 'key', 'pair-pem': 'smpair' };
        var ext = extMap[format] || '';
        var suggested = k.alias + (ext ? '.' + ext : '');
        var dialogId = await WS.openSaveDialog(purpose, suggested, ext);
        var info = await WS.pollDialog(dialogId, function (tick) {
          if (tick.state === 'OPENING') WS.announce('正在打开保存对话框…');
        });
        if (info.state === 'SELECTED') {
          await doExport(dialogId);
        } else if (info.state === 'CANCELLED') {
          WS.banner('已取消导出，未写入任何文件。', 'info', 4000);
        } else {
          WS.banner('保存对话框未成功（' + info.state + '），未导出。', 'warning', 5000);
        }
      } catch (err) {
        WS.banner(err.message || '打开保存对话框失败。', 'danger', 5000);
      }
    };

    if (plaintext) {
      WS.confirmAction({
        title: '导出明文私钥？',
        lines: [
          '即将导出明文私钥。任何拿到文件的人都能冒充你。',
          '请只保存到受控目录（如加密的 U 盘、本机受 ACL 保护的目录）。',
          '导出后不留临时副本。'
        ],
        confirmLabel: '我理解风险，继续导出',
        danger: true,
        requireCheckbox: { label: '我确认：任何拿到此文件的人都能冒充我' },
        onConfirm: startSaveDialog
      });
    } else {
      startSaveDialog();
    }
  }

  /* ================================================================== */
  /* 导入                                                                */
  /* ================================================================== */

  function bindExportCards() {
    var pubBtn = $('export-pub-btn');
    if (pubBtn) pubBtn.addEventListener('click', function () {
      var k = selectedKey();
      if (!k) { WS.banner('请先在上方列表选择一把密钥。', 'warning', 4000); return; }
      exportKey(k, 'pub-pem', 'KEY_EXPORT_PUB', false);
    });
    var privBtn = $('export-private-btn');
    if (privBtn) privBtn.addEventListener('click', function () {
      var k = selectedKey();
      if (!k) { WS.banner('请先在上方列表选择一把密钥。', 'warning', 4000); return; }
      if (!k.hasPrivateKey) { WS.banner('这把密钥没有私钥，无法导出私钥文件。', 'warning', 5000); return; }
      exportKey(k, 'p8-pem', 'KEY_EXPORT_PRIVATE', true);
    });
    var pairBtn = $('export-pair-btn');
    if (pairBtn) pairBtn.addEventListener('click', function () {
      var k = selectedKey();
      if (!k) { WS.banner('请先在上方列表选择一把密钥。', 'warning', 4000); return; }
      if (!k.hasPrivateKey) { WS.banner('这把密钥没有私钥，无法导出成对文件。', 'warning', 5000); return; }
      exportKey(k, 'pair-pem', 'KEY_EXPORT_PAIR', true);
    });
  }

  function bindImport() {
    var pickBtn = $('import-pick-file');
    if (pickBtn) pickBtn.addEventListener('click', importFromFile);
    var pasteBtn = $('import-paste-submit');
    if (pasteBtn) pasteBtn.addEventListener('click', importFromPaste);
  }

  /** 导入前的统一确认：显示指纹，要求确认；然后提交。 */
  function confirmAndImport(payload, fingerprint, onDone) {
    WS.confirmAction({
      title: '核对指纹后导入？',
      lines: [
        '导入前请与对方核对指纹一致：',
        '指纹：' + (fingerprint || '（服务端未提供，请谨慎）'),
        '导入后此人出现在密钥列表；未验证的公钥不能用于验签。'
      ],
      confirmLabel: '指纹一致，导入',
      onConfirm: async function () {
        payload.confirmFingerprint = fingerprint;
        try {
          var key = await WS.api('POST', '/api/keys/import', payload);
          WS.banner('已导入“' + (key.alias || '联系人') + '”。', 'success', 4000);
          await loadKeys();
          if (key.keyId) {
            state.selectedKeyId = key.keyId;
            renderList();
            renderDetail(key);
          }
          if (onDone) onDone();
        } catch (err) {
          handleImportError(err);
        }
      }
    });
  }

  function handleImportError(err) {
    if (err && (err.code === 'key_exists' || err.code === 'key_alias_conflict')) {
      WS.banner(err.message || '该密钥已存在。', 'warning', 7000);
      return;
    }
    // 两步导入：服务端要求先确认指纹（data 中带指纹）
    if (err && err.data && err.data.fingerprint && err._importPayload) {
      confirmAndImport(err._importPayload, err.data.fingerprint);
      return;
    }
    WS.banner(err.message || '导入失败。', 'danger', 6000);
  }

  async function importFromPaste() {
    var pemEl = $('import-pem');
    var aliasEl = $('import-alias-paste');
    var errEl = $('import-paste-error');
    errEl.textContent = '';
    var pem = pemEl ? pemEl.value : '';
    if (!pem.trim()) {
      errEl.textContent = '请粘贴公钥 PEM 文本（-----BEGIN PUBLIC KEY----- 开头）。';
      return;
    }
    if (/BEGIN (ENCRYPTED )?PRIVATE KEY/.test(pem)) {
      errEl.textContent = '这里只接受公钥文本。私钥请通过 .smpair 文件导入，且需要明确确认。';
      return;
    }
    var payload = {
      pem: pem,
      alias: aliasEl && aliasEl.value.trim() ? aliasEl.value.trim() : undefined,
      confirmPlaintextPrivate: false
    };
    payload._importPayload = payload;
    try {
      // 先尝试直接导入；若服务端要求指纹确认，会带 data.fingerprint 返回
      var key = await WS.api('POST', '/api/keys/import', payload);
      WS.banner('已导入“' + (key.alias || '联系人') + '”。', 'success', 4000);
      if (pemEl) pemEl.value = '';
      await loadKeys();
    } catch (err) {
      err._importPayload = payload;
      handleImportError(err);
    }
  }

  async function importFromFile() {
    var errEl = $('import-file-error');
    errEl.textContent = '';
    try {
      var dialogId = await WS.openDialog('KEY_IMPORT_PUB');
      var info = await WS.pollDialog(dialogId, function (tick) {
        if (tick.state === 'OPENING') WS.announce('正在打开文件选择窗口…');
      });
      if (info.state !== 'SELECTED') {
        if (info.state === 'CANCELLED') WS.banner('已取消导入。', 'info', 3000);
        else WS.banner('文件选择未成功（' + info.state + '）。', 'warning', 5000);
        return;
      }
      var isPair = (info.fileName || '').toLowerCase().endsWith('.smpair');
      var aliasEl = $('import-alias-file');
      var payload = {
        dialogId: dialogId,
        alias: aliasEl && aliasEl.value.trim() ? aliasEl.value.trim() : undefined,
        confirmPlaintextPrivate: isPair // .smpair 含明文私钥
      };
      if (isPair) {
        WS.confirmAction({
          title: '导入 .smpair（含明文私钥）？',
          lines: [
            '你选择的文件包含明文私钥。导入后私钥会用主口令加密存入本机密钥库。',
            '请确认这是你本人的密钥文件，且来源可信。'
          ],
          confirmLabel: '我确认这是明文私钥，导入',
          danger: true,
          requireCheckbox: { label: '我确认这是明文私钥文件' },
          onConfirm: async function () {
            payload.confirmPlaintextPrivate = true;
            await tryImportWithFingerprint(payload);
          }
        });
      } else {
        await tryImportWithFingerprint(payload);
      }
    } catch (err) {
      errEl.textContent = err.message || '导入流程失败。';
    }
  }

  /** 尝试导入；若服务端要求指纹确认，弹出确认后重发。 */
  async function tryImportWithFingerprint(payload) {
    try {
      var key = await WS.api('POST', '/api/keys/import', payload);
      WS.banner('已导入“' + (key.alias || '联系人') + '”。', 'success', 4000);
      await loadKeys();
      if (key.keyId) {
        state.selectedKeyId = key.keyId;
        renderList();
        renderDetail(key);
      }
    } catch (err) {
      if (err && err.data && err.data.fingerprint) {
        confirmAndImport(payload, err.data.fingerprint);
      } else {
        handleImportError(err);
      }
    }
  }

  /* ================================================================== */
  /* 备份 / 恢复                                                        */
  /* ================================================================== */

  function bindBackupRestore() {
    var backupBtn = $('vault-backup-btn');
    if (backupBtn) backupBtn.addEventListener('click', doBackup);
    var restorePick = $('vault-restore-pick');
    if (restorePick) restorePick.addEventListener('click', doRestorePick);
    var restorePreviewBtn = $('vault-restore-preview');
    if (restorePreviewBtn) restorePreviewBtn.addEventListener('click', doRestorePreview);
    var restoreBtn = $('vault-restore-confirm');
    if (restoreBtn) restoreBtn.addEventListener('click', doRestoreConfirm);

    // 显示密钥库标签
    var labelEl = $('vault-keyring-label');
    if (labelEl) {
      var status = WS.vaultStatus();
      labelEl.textContent = (status && status.keyringLabel) || 'data/keyring.wsk';
    }
  }

  async function doBackup() {
    try {
      var dialogId = await WS.openDialog('VAULT_BACKUP');
      var info = await WS.pollDialog(dialogId, function (tick) {
        if (tick.state === 'OPENING') WS.announce('正在打开保存对话框…');
      });
      if (info.state !== 'SELECTED') {
        WS.banner(info.state === 'CANCELLED' ? '已取消备份。' : '备份未成功（' + info.state + '）。',
          info.state === 'CANCELLED' ? 'info' : 'warning', 4000);
        return;
      }
      var res = await WS.api('POST', '/api/vault/backup', { dialogId: dialogId });
      var okEl = $('vault-backup-result');
      if (okEl) {
        okEl.hidden = false;
        okEl.textContent = '备份已保存：' + (res.fileName || '完成') + '（密钥库代次 generation ' +
          (res.generation !== undefined ? res.generation : '—') + '）。备份仍用当前主口令加密；改口令后旧备份需要旧口令。';
      }
      WS.banner('备份完成。', 'success', 5000);
    } catch (err) {
      WS.banner(err.message || '备份失败。', 'danger', 6000);
    }
  }

  async function doRestorePick() {
    var errEl = $('vault-restore-error');
    errEl.textContent = '';
    try {
      var dialogId = await WS.openDialog('VAULT_RESTORE');
      var info = await WS.pollDialog(dialogId, function (tick) {
        if (tick.state === 'OPENING') WS.announce('正在打开文件选择窗口…');
      });
      if (info.state !== 'SELECTED') {
        WS.banner(info.state === 'CANCELLED' ? '已取消。' : '选择未成功（' + info.state + '）。',
          info.state === 'CANCELLED' ? 'info' : 'warning', 4000);
        return;
      }
      state.restoreDialogId = dialogId;
      state.restorePreview = null;
      var pickEl = $('vault-restore-picked');
      if (pickEl) {
        pickEl.hidden = false;
        pickEl.textContent = '已选择备份文件：' + (info.fileName || '—') + '。请输入该备份创建时的主口令并预览。';
      }
      var previewWrap = $('vault-restore-preview-wrap');
      if (previewWrap) previewWrap.hidden = false;
    } catch (err) {
      errEl.textContent = err.message || '打开文件选择窗口失败。';
    }
  }

  async function doRestorePreview() {
    var errEl = $('vault-restore-error');
    errEl.textContent = '';
    var pwEl = $('vault-restore-password');
    if (!state.restoreDialogId) {
      errEl.textContent = '请先选择备份文件。';
      return;
    }
    if (!pwEl || !pwEl.value) {
      errEl.textContent = '请输入该备份创建时的主口令。';
      return;
    }
    try {
      var preview = await WS.api('POST', '/api/vault/restore/preview', {
        dialogId: state.restoreDialogId,
        password: pwEl.value
      });
      state.restorePreview = preview;
      var out = $('vault-restore-preview-out');
      out.textContent = '';
      var lines = [
        '备份文件：' + (preview.backupLabel || preview.fileName || '—'),
        '条目数：' + (preview.recordCount !== undefined ? preview.recordCount : '—'),
        '别名预览：' + ((preview.aliases && preview.aliases.length) ? preview.aliases.join('、') : '—'),
        '代次（generation）：' + (preview.generation !== undefined ? preview.generation : '—')
      ];
      lines.forEach(function (line) {
        out.appendChild(document.createElement('li')).textContent = line;
      });
      var confirmBtn = $('vault-restore-confirm');
      if (confirmBtn) confirmBtn.disabled = false;
      WS.announce('备份预览已生成，请确认后替换。');
    } catch (err) {
      errEl.textContent = err.message || '预览失败：备份可能损坏或口令不对。';
    }
  }

  function doRestoreConfirm() {
    if (!state.restoreDialogId || !state.restorePreview) {
      WS.banner('请先预览备份。', 'warning', 4000);
      return;
    }
    var pwEl = $('vault-restore-password');
    WS.confirmAction({
      title: '确认恢复并替换当前密钥库？',
      lines: [
        '恢复会替换当前密钥库，当前文件保留为 .bak。',
        '旧备份需要旧口令；恢复后请用该备份的主口令解锁。',
        '请确认备份别名列表包含你的“我的密钥”。'
      ],
      confirmLabel: '确认替换',
      danger: true,
      requireCheckbox: { label: '我已核对备份内容，确认替换' },
      onConfirm: async function () {
        try {
          var res = await WS.api('POST', '/api/vault/restore', {
            dialogId: state.restoreDialogId,
            password: pwEl ? pwEl.value : '',
            confirm: true
          });
          WS.banner('恢复完成（' + (res.recordCount !== undefined ? res.recordCount : '?') + ' 条记录）。请重新解锁。', 'success', 10000);
          state.restoreDialogId = null;
          state.restorePreview = null;
          var status = await WS.refreshVaultStatus();
          applyLockState(status);
        } catch (err) {
          WS.banner(err.message || '恢复失败。', 'danger', 6000);
        }
      }
    });
  }

  /* ================================================================== */
  /* 设置 / 关于 / 诊断                                                  */
  /* ================================================================== */

  function bindSettings() {
    var autoLockBtn = $('autolock-save');
    if (autoLockBtn) autoLockBtn.addEventListener('click', saveAutoLock);
    var changePwBtn = $('change-password-submit');
    if (changePwBtn) changePwBtn.addEventListener('click', changePassword);
  }

  async function refreshAppInfo() {
    try {
      var info = await WS.api('GET', '/api/app/info');
      setText('about-version', info.version);
      setText('about-port', info.port);
      setText('about-url', info.url);
      setText('about-keyring', info.keyringLabel);
      setText('about-log', info.logLabel);
      setText('about-vault-state', info.vaultState);
      setText('about-vault-file-state', info.vaultFileState);
      setText('about-active-jobs', info.activeJobs);
      var labelEl = $('vault-keyring-label');
      if (labelEl && info.keyringLabel) labelEl.textContent = info.keyringLabel;
    } catch (e) { /* 模板默认值已显示 */ }
  }

  function setText(id, value) {
    var el = $(id);
    if (el && value !== undefined && value !== null) el.textContent = String(value);
  }

  async function saveAutoLock() {
    var input = $('autolock-minutes');
    var errEl = $('autolock-error');
    errEl.textContent = '';
    var minutes = parseInt(input && input.value, 10);
    if (isNaN(minutes) || minutes < 5 || minutes > 120) {
      errEl.textContent = '自动锁定时长需在 5–120 分钟之间。';
      return;
    }
    try {
      await WS.api('POST', '/api/vault/auto-lock', { minutes: minutes });
      WS.banner('已保存：无操作 ' + minutes + ' 分钟后自动锁定（写回 config/application.yml，重启仍生效）。', 'success', 7000);
      await WS.refreshVaultStatus();
    } catch (err) {
      errEl.textContent = err.message || '保存失败。';
    }
  }

  async function changePassword() {
    var oldEl = $('cp-old');
    var newEl = $('cp-new');
    var confirmEl = $('cp-confirm');
    var errEl = $('change-password-error');
    errEl.textContent = '';
    if (!oldEl || !oldEl.value || !newEl || newEl.value.length < 10) {
      errEl.textContent = '请输入旧口令和至少 10 个字符的新口令。';
      return;
    }
    if (newEl.value !== (confirmEl ? confirmEl.value : '')) {
      errEl.textContent = '新口令两次输入不一致。';
      return;
    }
    WS.confirmAction({
      title: '修改主口令？',
      lines: [
        '修改后，旧备份文件仍需使用旧口令。',
        '所有私钥会用新口令重新加密，旧密文仍可解密。'
      ],
      confirmLabel: '确认修改',
      onConfirm: async function () {
        try {
          var res = await WS.api('POST', '/api/vault/change-password', {
            oldPassword: oldEl.value,
            newPassword: newEl.value,
            confirm: confirmEl ? confirmEl.value : ''
          });
          oldEl.value = '';
          newEl.value = '';
          if (confirmEl) confirmEl.value = '';
          var noteEl = $('change-password-note');
          if (noteEl) {
            noteEl.hidden = false;
            noteEl.textContent = (res && res.backupNote) || '主口令已修改。旧备份仍需旧口令。';
          }
          WS.banner('主口令已修改。', 'success', 5000);
        } catch (err) {
          errEl.textContent = err.message || '修改失败。';
        }
      }
    });
  }
})();
