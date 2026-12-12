import * as core from './core.js';

const APP_VERSION = '1.0.0';
const VAULT_KEY = 'hzauth.vault.v1';
const RING = 2 * Math.PI * 15; // circunferência do anel (r = 15)

const $ = (sel) => document.querySelector(sel);

let session = null;          // { key, salt, iterations, data }
const codeCache = new Map(); // id -> { counter, secret, code }
let tickHandle = null;
let ticking = false;
let lockHandle = null;
let hiddenAt = 0;
let scan = null;
let installPrompt = null;

// ---------- utilidades ----------

function showScreen(name) {
  for (const el of document.querySelectorAll('.screen')) el.hidden = el.id !== `screen-${name}`;
}

let toastTimer;
function toast(msg, ms = 3000) {
  const el = $('#toast');
  el.textContent = msg;
  if (el.showPopover) {
    try { el.hidePopover(); } catch { /* já estava oculto */ }
    el.showPopover();
  }
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.remove('show');
    setTimeout(() => { try { el.hidePopover?.(); } catch { /* ok */ } }, 250);
  }, ms);
}

function dialogResult(d) {
  return new Promise((resolve) => d.addEventListener('close', () => resolve(d.returnValue), { once: true }));
}

function openDialog(sel) {
  const d = $(sel);
  d.returnValue = '';
  if (!d.open) d.showModal();
  return d;
}

function closeAllDialogs() {
  for (const d of document.querySelectorAll('dialog[open]')) d.close('cancel');
}

async function confirmBox(message, okLabel = 'Confirmar', danger = false) {
  $('#confirm-msg').textContent = message;
  const ok = $('#confirm-ok');
  ok.textContent = okLabel;
  ok.classList.toggle('danger', danger);
  ok.classList.toggle('primary', !danger);
  const d = openDialog('#dlg-confirm');
  return (await dialogResult(d)) === 'ok';
}

let pwConfirmMode = false;
async function askPassword({ title, message = '', confirm = false, autocomplete = 'current-password' }) {
  pwConfirmMode = confirm;
  $('#pw-title').textContent = title;
  $('#pw-msg').textContent = message;
  $('#pw-msg').hidden = !message;
  const p1 = $('#pw-input'), p2 = $('#pw-input2');
  p1.value = ''; p2.value = '';
  p1.autocomplete = autocomplete; p2.autocomplete = autocomplete;
  p1.minLength = confirm ? 8 : 0;
  p2.hidden = !confirm;
  $('#pw-error').textContent = '';
  const d = openDialog('#dlg-password');
  p1.focus();
  const res = await dialogResult(d);
  const value = p1.value;
  p1.value = ''; p2.value = '';
  return res === 'ok' ? value : null;
}

$('#form-password').addEventListener('submit', (e) => {
  if (e.submitter?.value !== 'ok' || !pwConfirmMode) return;
  const p1 = $('#pw-input').value, p2 = $('#pw-input2').value;
  if (p1.length < 8) { e.preventDefault(); $('#pw-error').textContent = 'Use pelo menos 8 caracteres.'; return; }
  if (p1 !== p2) { e.preventDefault(); $('#pw-error').textContent = 'As senhas não conferem.'; }
});

async function busy(btn, label, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}

function newId() {
  return crypto.randomUUID ? crypto.randomUUID() : core.bytesToBase64(core.randomBytes(12));
}

function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

function formatCode(code) {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  if (code.length === 7) return `${code.slice(0, 3)} ${code.slice(3)}`;
  return code;
}

function avatarColor(text) {
  let h = 0;
  for (const ch of text) h = (h * 31 + ch.codePointAt(0)) % 360;
  return `hsl(${h} 55% 45%)`;
}

function accountLabel(a) {
  return a.issuer ? (a.name ? `${a.issuer} (${a.name})` : a.issuer) : (a.name || 'Sem nome');
}

// ---------- cofre ----------

function storedBlob() {
  try { return JSON.parse(localStorage.getItem(VAULT_KEY)); } catch { return null; }
}

function emptyData() {
  return { accounts: [], settings: { autoLockMin: 5 }, changedAt: 0, backupAt: 0 };
}

async function persist(accountsChanged = true) {
  if (accountsChanged) session.data.changedAt = Date.now();
  const blob = await core.sealVault(session.data, session.key, session.salt, session.iterations);
  localStorage.setItem(VAULT_KEY, JSON.stringify(blob));
  updateBackupBanner();
}

function enterSession(opened) {
  const data = { ...emptyData(), ...opened.data };
  data.settings = { ...emptyData().settings, ...(opened.data.settings || {}) };
  session = { key: opened.key, salt: opened.salt, iterations: opened.iterations, data };
  $('#search').value = '';
  showScreen('main');
  renderList();
  startTick();
  armLock();
  navigator.storage?.persist?.().catch(() => {});
}

function lock() {
  session = null;
  codeCache.clear();
  stopTick();
  stopScanner();
  closeAllDialogs();
  clearTimeout(lockHandle);
  $('#list').textContent = '';
  $('#unlock-error').textContent = '';
  showScreen('unlock');
}

function armLock() {
  clearTimeout(lockHandle);
  if (!session) return;
  const min = Number(session.data.settings.autoLockMin);
  if (min > 0) lockHandle = setTimeout(lock, min * 60000);
}

for (const ev of ['pointerdown', 'keydown']) {
  document.addEventListener(ev, () => { if (session) armLock(); }, { passive: true, capture: true });
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    hiddenAt = Date.now();
    return;
  }
  if (!session) return;
  const min = Number(session.data.settings.autoLockMin);
  if (min > 0 && Date.now() - hiddenAt > min * 60000) lock();
  else tick();
});

// ---------- primeiro uso e desbloqueio ----------

$('#form-setup').addEventListener('submit', async (e) => {
  e.preventDefault();
  const p1 = $('#setup-pass').value, p2 = $('#setup-pass2').value;
  const err = $('#setup-error');
  if (p1.length < 8) { err.textContent = 'Use pelo menos 8 caracteres.'; return; }
  if (p1 !== p2) { err.textContent = 'As senhas não conferem.'; return; }
  err.textContent = '';
  await busy(e.submitter || $('#form-setup button[type=submit]'), 'Criando…', async () => {
    const v = await core.createVault(emptyData(), p1);
    localStorage.setItem(VAULT_KEY, JSON.stringify(v.blob));
    $('#setup-pass').value = ''; $('#setup-pass2').value = '';
    enterSession({ ...v, data: emptyData() });
  });
});

$('#form-unlock').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = $('#unlock-pass');
  const err = $('#unlock-error');
  err.textContent = '';
  await busy(e.submitter || $('#form-unlock button[type=submit]'), 'Abrindo…', async () => {
    try {
      const opened = await core.openVault(storedBlob(), input.value);
      input.value = '';
      enterSession(opened);
    } catch (ex) {
      err.textContent = ex.message;
      input.select();
    }
  });
});

$('#btn-setup-restore').addEventListener('click', () => pickBackup(true));

// ---------- lista ----------

function byId(id) { return session?.data.accounts.find((a) => a.id === id); }

const CARD_HTML = `
  <button class="card-main" type="button">
    <span class="avatar"></span>
    <span class="info"><span class="issuer"></span><span class="name"></span><span class="code">––– –––</span></span>
  </button>
  <span class="side">
    <svg class="ring" viewBox="0 0 36 36" aria-hidden="true"><circle class="ring-bg" cx="18" cy="18" r="15"/><circle class="ring-fg" cx="18" cy="18" r="15"/></svg>
    <button class="icon-btn next" type="button" title="Próximo código" aria-label="Próximo código" hidden>
      <svg viewBox="0 0 24 24"><path d="M20 12a8 8 0 11-2.3-5.7M20 4v5h-5"/></svg>
    </button>
    <button class="icon-btn more" type="button" title="Editar" aria-label="Editar">
      <svg viewBox="0 0 24 24"><circle cx="12" cy="5" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="12" cy="19" r="1"/></svg>
    </button>
  </span>`;

function renderList() {
  if (!session) return;
  const list = $('#list');
  list.textContent = '';
  const accounts = session.data.accounts;
  const q = $('#search').value.trim().toLowerCase();
  $('#empty').hidden = accounts.length > 0;
  $('#search').hidden = accounts.length < 5;
  for (const a of accounts) {
    if (q && !`${a.issuer} ${a.name}`.toLowerCase().includes(q)) continue;
    const li = document.createElement('li');
    li.className = 'card';
    li.dataset.id = a.id;
    li.innerHTML = CARD_HTML;
    const title = a.issuer || a.name || 'Sem nome';
    li.querySelector('.issuer').textContent = title;
    li.querySelector('.name').textContent = a.issuer ? a.name : '';
    const av = li.querySelector('.avatar');
    av.textContent = title.trim().charAt(0).toUpperCase() || '?';
    av.style.background = avatarColor(title);
    const fg = li.querySelector('.ring-fg');
    fg.setAttribute('stroke-dasharray', String(RING));
    if (a.type === 'hotp') {
      li.querySelector('.ring').hidden = true;
      li.querySelector('.next').hidden = false;
    }
    list.append(li);
  }
  updateBackupBanner();
  tick();
}

$('#search').addEventListener('input', renderList);

$('#list').addEventListener('click', async (e) => {
  const li = e.target.closest('.card');
  if (!li || !session) return;
  const a = byId(li.dataset.id);
  if (!a) return;
  if (e.target.closest('.more')) { openEdit(a.id); return; }
  if (e.target.closest('.next')) {
    a.counter += 1;
    codeCache.delete(a.id);
    await persist(false);
    await tick();
    return;
  }
  if (e.target.closest('.card-main')) {
    const code = codeCache.get(a.id)?.code;
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      li.classList.add('copied');
      setTimeout(() => li.classList.remove('copied'), 600);
      toast('Código copiado');
    } catch {
      toast(`Código: ${code}`);
    }
  }
});

async function codeFor(a, counter) {
  const c = codeCache.get(a.id);
  if (c && c.counter === counter && c.secret === a.secret) return c.code;
  const code = await core.hotp(a.secret, counter, a);
  codeCache.set(a.id, { counter, secret: a.secret, code });
  return code;
}

async function tick() {
  if (!session || ticking) return;
  ticking = true;
  try {
    const now = Date.now();
    for (const li of $('#list').children) {
      const a = byId(li.dataset.id);
      if (!a) continue;
      let counter = a.counter;
      if (a.type === 'totp') {
        counter = core.totpCounter(a.period, now);
        const remain = a.period - ((now / 1000) % a.period);
        li.querySelector('.ring-fg').setAttribute('stroke-dashoffset', String(RING * (1 - remain / a.period)));
        li.classList.toggle('expiring', remain <= 5);
      }
      try {
        li.querySelector('.code').textContent = formatCode(await codeFor(a, counter));
      } catch {
        li.querySelector('.code').textContent = 'erro';
      }
    }
  } finally {
    ticking = false;
  }
}

function startTick() { stopTick(); tickHandle = setInterval(tick, 500); }
function stopTick() { clearInterval(tickHandle); tickHandle = null; }

function updateBackupBanner() {
  const d = session?.data;
  $('#backup-banner').hidden = !(d && d.accounts.length && d.changedAt > d.backupAt);
}

// ---------- importação ----------

function parseQrText(text) {
  const t = String(text).trim();
  if (/^otpauth-migration:/i.test(t)) return core.parseMigration(t);
  if (/^otpauth:/i.test(t)) return { accounts: [core.parseOtpauth(t)], skipped: [], batchSize: 1, batchIndex: 0, batchId: null };
  throw new Error('Este QR code não é de uma conta de autenticação.');
}

async function addAccounts(list) {
  let added = 0, dup = 0;
  for (const a of list) {
    const exists = session.data.accounts.some((b) => b.secret === a.secret && b.issuer === a.issuer && b.name === a.name);
    if (exists) { dup++; continue; }
    session.data.accounts.push({ ...a, id: newId(), addedAt: Date.now() });
    added++;
  }
  if (added) await persist(true);
  renderList();
  return { added, dup };
}

function describeImport({ added, dup }, skipped = []) {
  const parts = [];
  parts.push(added ? `${plural(added, 'conta importada', 'contas importadas')}` : 'Nenhuma conta nova');
  if (dup) parts.push(`${plural(dup, 'já existia', 'já existiam')}`);
  if (skipped.length) parts.push(`${plural(skipped.length, 'ignorada', 'ignoradas')}: ${skipped.map((s) => `${s.label} (${s.reason})`).join('; ')}`);
  return parts.join(' · ');
}

$('#btn-add').addEventListener('click', () => openDialog('#dlg-add'));
$('#btn-empty-scan').addEventListener('click', openScanner);
$('#btn-empty-image').addEventListener('click', () => $('#file-image').click());
$('#add-scan').addEventListener('click', () => { $('#dlg-add').close(); openScanner(); });
$('#add-image').addEventListener('click', () => { $('#dlg-add').close(); $('#file-image').click(); });
$('#add-uri').addEventListener('click', () => {
  $('#dlg-add').close();
  $('#uri-text').value = '';
  $('#uri-error').textContent = '';
  openDialog('#dlg-uri');
  $('#uri-text').focus();
});
$('#add-manual').addEventListener('click', () => {
  $('#dlg-add').close();
  $('#form-manual').reset();
  $('#man-error').textContent = '';
  openDialog('#dlg-manual');
  $('#man-issuer').focus();
});

$('#form-uri').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'ok') return;
  e.preventDefault();
  const lines = $('#uri-text').value.split(/\s*\n\s*/).map((l) => l.trim()).filter(Boolean);
  const accounts = [], skipped = [];
  try {
    for (const line of lines) {
      const r = parseQrText(line);
      accounts.push(...r.accounts);
      skipped.push(...r.skipped);
    }
  } catch (ex) {
    $('#uri-error').textContent = ex.message;
    return;
  }
  const res = await addAccounts(accounts);
  $('#dlg-uri').close();
  toast(describeImport(res, skipped), 5000);
});

$('#form-manual').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'ok') return;
  e.preventDefault();
  let acc;
  try {
    acc = core.normalizeAccount({
      issuer: $('#man-issuer').value,
      name: $('#man-name').value,
      secret: $('#man-secret').value,
      type: $('#man-type').value,
      algorithm: $('#man-alg').value,
      digits: $('#man-digits').value,
      period: $('#man-period').value,
      counter: $('#man-counter').value,
    });
    if (!acc.issuer && !acc.name) throw new Error('Preencha o serviço ou a conta.');
    await core.hotp(acc.secret, 0, acc);
  } catch (ex) {
    $('#man-error').textContent = ex.message;
    return;
  }
  const res = await addAccounts([acc]);
  $('#dlg-manual').close();
  toast(res.added ? 'Conta adicionada' : 'Essa conta já existe');
});

// ---------- leitura de QR (câmera e imagem) ----------

async function makeDetector() {
  try {
    if ('BarcodeDetector' in window) {
      const formats = await window.BarcodeDetector.getSupportedFormats();
      if (formats.includes('qr_code')) return new window.BarcodeDetector({ formats: ['qr_code'] });
    }
  } catch { /* sem detector nativo */ }
  return null;
}

function jsqrDecode(source, w, h, maxSide, thorough) {
  if (typeof window.jsQR !== 'function') return null;
  const scale = Math.min(1, maxSide / Math.max(w, h));
  const cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
  const canvas = $('#scan-canvas');
  canvas.width = cw;
  canvas.height = ch;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(source, 0, 0, cw, ch);
  const img = ctx.getImageData(0, 0, cw, ch);
  const r = window.jsQR(img.data, cw, ch, { inversionAttempts: thorough ? 'attemptBoth' : 'dontInvert' });
  return r?.data || null;
}

async function detectNative(detector, source) {
  if (!detector) return null;
  try {
    const r = await detector.detect(source);
    return r.length ? r[0].rawValue : null;
  } catch { return null; }
}

function setScanStatus(msg) { $('#scan-status').textContent = msg; }

async function openScanner() {
  const d = openDialog('#dlg-scan');
  setScanStatus('Abrindo a câmera…');
  if (!navigator.mediaDevices?.getUserMedia) {
    setScanStatus('A câmera não está disponível neste navegador. Use "Ler QR de uma imagem".');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
    if (!d.open) { stream.getTracks().forEach((t) => t.stop()); return; }
    const video = $('#scan-video');
    video.srcObject = stream;
    await video.play();
    scan = { stream, detector: await makeDetector(), seen: new Set(), batches: new Map(), busy: false, timer: null };
    setScanStatus('Aponte para o QR code.');
    scan.timer = setInterval(scanFrame, 200);
  } catch (err) {
    setScanStatus(err.name === 'NotAllowedError'
      ? 'A permissão da câmera foi negada. Libere a câmera nas configurações do navegador ou use "Ler QR de uma imagem".'
      : `Não foi possível abrir a câmera: ${err.message}`);
  }
}

async function scanFrame() {
  if (!scan || scan.busy) return;
  const v = $('#scan-video');
  if (v.readyState < 2 || !v.videoWidth) return;
  scan.busy = true;
  try {
    const text = (await detectNative(scan.detector, v)) || jsqrDecode(v, v.videoWidth, v.videoHeight, 720, false);
    if (text && scan && !scan.seen.has(text)) {
      scan.seen.add(text);
      await handleScanned(text);
    }
  } finally {
    if (scan) scan.busy = false;
  }
}

async function handleScanned(text) {
  let parsed;
  try { parsed = parseQrText(text); } catch (ex) { setScanStatus(ex.message); return; }
  const res = await addAccounts(parsed.accounts);
  navigator.vibrate?.(60);
  const summary = describeImport(res, parsed.skipped);
  if (parsed.batchSize > 1) {
    const key = parsed.batchId ?? 'lote';
    const set = scan.batches.get(key) || new Set();
    set.add(parsed.batchIndex);
    scan.batches.set(key, set);
    if (set.size < parsed.batchSize) {
      setScanStatus(`QR ${set.size} de ${parsed.batchSize} lido. ${summary}. Agora mostre o próximo QR (no Google, toque em "Próxima").`);
      return;
    }
  }
  setScanStatus(`Pronto! ${summary}.`);
  toast(summary, 5000);
  setTimeout(() => { if ($('#dlg-scan').open) $('#dlg-scan').close(); }, 1500);
}

function stopScanner() {
  if (scan) {
    clearInterval(scan.timer);
    scan.stream.getTracks().forEach((t) => t.stop());
    scan = null;
  }
  const v = $('#scan-video');
  v.pause();
  v.srcObject = null;
}
$('#dlg-scan').addEventListener('close', stopScanner);

$('#file-image').addEventListener('change', async (e) => {
  const files = [...e.target.files];
  e.target.value = '';
  if (!files.length || !session) return;
  const detector = await makeDetector();
  const total = { added: 0, dup: 0 };
  const skipped = [], failed = [];
  for (const f of files) {
    try {
      const bmp = await createImageBitmap(f);
      const text = (await detectNative(detector, bmp))
        || jsqrDecode(bmp, bmp.width, bmp.height, 1600, true)
        || jsqrDecode(bmp, bmp.width, bmp.height, 800, true);
      bmp.close?.();
      if (!text) { failed.push(`${f.name}: nenhum QR encontrado`); continue; }
      const parsed = parseQrText(text);
      const r = await addAccounts(parsed.accounts);
      total.added += r.added;
      total.dup += r.dup;
      skipped.push(...parsed.skipped);
    } catch (ex) {
      failed.push(`${f.name}: ${ex.message}`);
    }
  }
  let msg = describeImport(total, skipped);
  if (failed.length) msg += ` · Falhou: ${failed.join('; ')}`;
  toast(msg, 6000);
});

// ---------- editar ----------

let editingId = null;

function openEdit(id) {
  const a = byId(id);
  if (!a) return;
  editingId = id;
  $('#edit-issuer').value = a.issuer;
  $('#edit-name').value = a.name;
  $('#edit-details').textContent = a.type === 'hotp'
    ? `Por contador (HOTP) · ${a.algorithm} · ${a.digits} dígitos · contador ${a.counter}`
    : `Por tempo (TOTP) · ${a.algorithm} · ${a.digits} dígitos · ${a.period}s`;
  $('#edit-secret-box').hidden = true;
  $('#edit-secret').textContent = '';
  openDialog('#dlg-edit');
}

$('#form-edit').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'ok') return;
  const a = byId(editingId);
  if (!a) return;
  a.issuer = $('#edit-issuer').value.trim();
  a.name = $('#edit-name').value.trim();
  await persist(true);
  renderList();
});

async function moveAccount(delta) {
  const list = session.data.accounts;
  const i = list.findIndex((a) => a.id === editingId);
  const j = i + delta;
  if (i < 0 || j < 0 || j >= list.length) return;
  [list[i], list[j]] = [list[j], list[i]];
  await persist(false);
  renderList();
  toast(delta < 0 ? 'Movida para cima' : 'Movida para baixo', 1200);
}
$('#edit-up').addEventListener('click', () => moveAccount(-1));
$('#edit-down').addEventListener('click', () => moveAccount(1));

$('#edit-reveal').addEventListener('click', () => {
  const a = byId(editingId);
  if (!a) return;
  $('#edit-secret').textContent = a.secret.replace(/(.{4})/g, '$1 ').trim();
  $('#edit-secret-box').hidden = false;
});

$('#edit-copy-link').addEventListener('click', async () => {
  const a = byId(editingId);
  if (!a) return;
  try { await navigator.clipboard.writeText(core.toOtpauth(a)); toast('Link copiado'); } catch { toast('Não foi possível copiar'); }
});

$('#edit-delete').addEventListener('click', async () => {
  const a = byId(editingId);
  if (!a) return;
  $('#dlg-edit').close('cancel');
  const ok = await confirmBox(`Excluir "${accountLabel(a)}"? Se o 2FA ainda estiver ativo nesse serviço e você não tiver outra cópia da chave, perderá o acesso.`, 'Excluir', true);
  if (!ok) return;
  session.data.accounts = session.data.accounts.filter((x) => x.id !== a.id);
  codeCache.delete(a.id);
  await persist(true);
  renderList();
  toast('Conta excluída');
});

// ---------- configurações, backup e restauração ----------

$('#btn-lock').addEventListener('click', lock);

$('#btn-settings').addEventListener('click', async () => {
  $('#set-autolock').value = String(session.data.settings.autoLockMin);
  let persisted = '';
  try { persisted = (await navigator.storage?.persisted?.()) ? ' · armazenamento protegido' : ''; } catch { /* ok */ }
  const last = session.data.backupAt ? new Date(session.data.backupAt).toLocaleString('pt-BR') : 'nunca';
  $('#set-info').textContent = `Versão ${APP_VERSION} · ${plural(session.data.accounts.length, 'conta', 'contas')} · último backup: ${last}${persisted}`;
  openDialog('#dlg-settings');
});

$('#set-autolock').addEventListener('change', async (e) => {
  session.data.settings.autoLockMin = Number(e.target.value);
  await persist(false);
  armLock();
});

async function doBackup() {
  const previousBackupAt = session.data.backupAt;
  session.data.backupAt = Date.now();
  await persist(false);
  const text = localStorage.getItem(VAULT_KEY);
  const name = `hz-autenticador-backup-${new Date().toISOString().slice(0, 10)}.json`;
  const file = new File([text], name, { type: 'application/json' });
  const touch = matchMedia('(pointer: coarse)').matches;
  if (touch && navigator.canShare?.({ files: [file] })) {
    try {
      await navigator.share({ files: [file], title: 'Backup do HZ Autenticador' });
      toast('Backup salvo. Ele é criptografado com a sua senha mestra.');
      return;
    } catch (err) {
      if (err.name === 'AbortError') { session.data.backupAt = previousBackupAt; await persist(false); return; }
    }
  }
  const url = URL.createObjectURL(file);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  toast('Backup baixado. Guarde o arquivo fora deste aparelho (pendrive, Drive, outro PC).', 5000);
}
$('#set-backup').addEventListener('click', () => { $('#dlg-settings').close(); doBackup(); });
$('#btn-banner-backup').addEventListener('click', doBackup);

let restoreFresh = false;
function pickBackup(fresh) {
  restoreFresh = fresh;
  $('#file-backup').click();
}
$('#set-restore').addEventListener('click', () => { $('#dlg-settings').close(); pickBackup(false); });

$('#file-backup').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  let blob;
  try { blob = JSON.parse(await file.text()); } catch { toast('Arquivo inválido.'); return; }
  if (!core.isVaultBlob(blob)) { toast('Este arquivo não é um backup do HZ Autenticador.'); return; }
  const pass = await askPassword({ title: 'Senha do backup', message: 'Digite a senha mestra que estava em uso quando o backup foi feito.' });
  if (pass === null) return;
  let opened;
  try { opened = await core.openVault(blob, pass); } catch (ex) { toast(ex.message); return; }
  const accounts = [];
  for (const a of opened.data.accounts || []) {
    try { accounts.push(core.normalizeAccount(a)); } catch { /* conta inválida no backup */ }
  }
  if (restoreFresh && !session) {
    localStorage.setItem(VAULT_KEY, JSON.stringify(blob));
    enterSession(opened);
    toast(`${plural(accounts.length, 'conta restaurada', 'contas restauradas')}`);
    return;
  }
  if (!session) return;
  const res = await addAccounts(accounts);
  toast(describeImport(res), 5000);
});

$('#set-password').addEventListener('click', async () => {
  $('#dlg-settings').close();
  const current = await askPassword({ title: 'Senha atual' });
  if (current === null) return;
  try { await core.openVault(storedBlob(), current); } catch { toast('Senha atual incorreta.'); return; }
  const next = await askPassword({ title: 'Nova senha mestra', message: 'Mínimo 8 caracteres.', confirm: true, autocomplete: 'new-password' });
  if (next === null) return;
  const v = await core.createVault(session.data, next);
  session.key = v.key;
  session.salt = v.salt;
  session.iterations = v.iterations;
  await persist(true);
  toast('Senha alterada. Faça um novo backup: os backups antigos continuam abrindo só com a senha antiga.', 6000);
});

$('#set-export').addEventListener('click', async () => {
  $('#dlg-settings').close();
  const ok = await confirmBox('Isso mostra todas as suas chaves sem criptografia. Quem vir esse texto consegue gerar os seus códigos. Continuar?', 'Mostrar', true);
  if (!ok) return;
  $('#text-title').textContent = 'Links otpauth://';
  $('#text-area').value = session.data.accounts.map(core.toOtpauth).join('\n');
  openDialog('#dlg-text');
});

$('#text-copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('#text-area').value); toast('Copiado'); } catch { $('#text-area').select(); }
});
$('#dlg-text').addEventListener('close', () => { $('#text-area').value = ''; });

$('#set-wipe').addEventListener('click', async () => {
  $('#dlg-settings').close();
  const ok = await confirmBox('Apagar o cofre deste aparelho? Sem um backup, todas as chaves serão perdidas.', 'Apagar tudo', true);
  if (!ok) return;
  const sure = await confirmBox('Tem certeza? Essa ação não pode ser desfeita.', 'Sim, apagar', true);
  if (!sure) return;
  localStorage.removeItem(VAULT_KEY);
  lock();
  showScreen('setup');
});

// ---------- instalação e modo offline ----------

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  installPrompt = e;
  $('#btn-install').hidden = false;
});
$('#btn-install').addEventListener('click', async () => {
  if (!installPrompt) return;
  installPrompt.prompt();
  await installPrompt.userChoice.catch(() => {});
  installPrompt = null;
  $('#btn-install').hidden = true;
});

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}

// ---------- início ----------

if (storedBlob()) {
  showScreen('unlock');
  $('#unlock-pass').focus();
} else {
  showScreen('setup');
}
