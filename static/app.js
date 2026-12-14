'use strict';
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const when = iso => iso ? new Date(iso).toLocaleString() : '';
let me = null, notes = { items: [], unread: 0 }, notesOpen = false, poll = null;

async function api(method, path, body) {
  const o = { method, headers: { 'X-Requested-With': 'TrustVault' }, credentials: 'same-origin' };
  if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
  const r = await fetch(path, o);
  let j = {}; try { j = await r.json(); } catch (e) { }
  if (r.status === 401 && me) { me = null; route(); }
  if (!r.ok) { const e = new Error(j.error || 'Error ' + r.status); e.status = r.status; e.data = j; throw e; }
  return j;
}
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.style.display = 'block'; clearTimeout(toast.t); toast.t = setTimeout(() => t.style.display = 'none', 3500); }
function left(iso) {
  if (!iso) return '<span class="tag">No expiry</span>';
  const s = (new Date(iso) - Date.now()) / 1000;
  if (s <= 0) return '<span class="tag bad">Expired</span>';
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  const t = d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : Math.max(m, 1) + 'm';
  return `<span class="tag ${s < 86400 ? 'soon' : ''}" title="${esc(when(iso))}">${t} left</span>`;
}
const size = n => n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? Math.round(n / 1e3) + ' KB' : n ? n + ' B' : '';
const permTag = p => `<span class="tag ${p === 'download' ? 'dl' : ''}">${p === 'download' ? 'Can download' : 'View only'}</span>`;

/* ---------------- shell ---------------- */
async function boot() {
  try { const m = await api('GET', '/api/me'); me = m.id ? m : null; } catch (e) { me = null; }
  route();
}
window.addEventListener('hashchange', () => { closeModal(); route(); });

function route() {
  clearInterval(poll);
  if (!me) return authView();
  loadNotes(); poll = setInterval(loadNotes, 20000);
  const h = location.hash;
  let m;
  if ((m = h.match(/^#\/d\/([\w-]+)$/))) return docPage(m[1]);
  if (h === '#/activity') return activityView();
  return docsView();
}
function shell(html, tab) {
  $('#app').innerHTML = `<div class="top"><span class="brand">TrustVault</span>
    <a href="#/" class="${tab === 'docs' ? 'on' : ''}">My documents</a><a href="#/activity" class="${tab === 'act' ? 'on' : ''}">Activity log</a>
    <button class="bell" data-act="bell" aria-label="Notifications">&#128276;${notes.unread ? `<b>${notes.unread}</b>` : ''}</button>
    <span>${esc(me.name)}${me.is_admin ? ' (admin)' : ''}</span><a data-act="logout">Sign out</a>
    ${notesOpen ? notesPanel() : ''}</div><div class="wrap">${html}</div>`;
}
function authView(mode = 'login') {
  const su = mode === 'signup';
  $('#app').innerHTML = `<div class="card auth"><div class="brand">TrustVault</div><p class="mute">Share confidential documents with exactly the people you choose, for exactly as long as you choose.</p>
  <form id="authf">${su ? '<input name="name" placeholder="Full name" required autocomplete="name">' : ''}
  <input name="email" type="email" placeholder="Email" required autocomplete="email">
  <input name="password" type="password" placeholder="Password${su ? ' (8+ characters)' : ''}" required minlength="${su ? 8 : 1}" autocomplete="${su ? 'new-password' : 'current-password'}">
  <div class="err" id="autherr"></div><button class="btn">${su ? 'Create account' : 'Sign in'}</button></form>
  <p class="mute">${su ? 'Have an account?' : 'New here?'} <a href="#" data-act="${su ? 'tologin' : 'tosignup'}">${su ? 'Sign in' : 'Create an account'}</a></p></div>`;
  $('#authf').onsubmit = async ev => {
    ev.preventDefault();
    const b = Object.fromEntries(new FormData(ev.target));
    try { me = await api('POST', su ? '/api/signup' : '/api/login', b); route(); }
    catch (e) { $('#autherr').textContent = e.message; }
  };
}

/* ---------------- documents ---------------- */
async function docsView() {
  const d = await api('GET', '/api/docs');
  const owned = d.owned.map(x => `<tr><td><a href="#/d/${esc(x.id)}">${esc(x.name)}</a><div class="mute">${x.kind === 'url' ? 'Link' : esc(size(x.size))} &middot; added ${esc(when(x.created_at))}</div></td>
    <td>${x.shared_with ? x.shared_with + ' people' : '<span class="mute">Private</span>'}</td>
    <td class="act"><button class="btn sm ghost" data-act="open" data-id="${esc(x.id)}">Open</button> <button class="btn sm" data-act="share" data-id="${esc(x.id)}">Share</button>
    <button class="btn sm ghost" data-act="docaudit" data-id="${esc(x.id)}">History</button> <button class="btn sm danger" data-act="del" data-id="${esc(x.id)}">Delete</button></td></tr>`).join('');
  const shared = d.shared.map(x => `<tr><td><a href="#/d/${esc(x.id)}">${esc(x.name)}</a><div class="mute">from ${esc(x.owner_name)}</div></td><td>${permTag(x.perm)}</td><td>${left(x.expires_at)}</td>
    <td class="act"><button class="btn sm ghost" data-act="open" data-id="${esc(x.id)}">${x.kind === 'url' ? 'Open link' : 'View'}</button>
    ${x.perm === 'download' && x.kind === 'file' ? `<a class="btn sm" href="/api/docs/${esc(x.id)}/download">Download</a>` : ''}</td></tr>`).join('');
  const all = d.all ? `<div class="card"><h2>All documents (admin)</h2><div class="scroll"><table><tr><th>Name</th><th>Owner</th><th></th></tr>${d.all.map(x =>
    `<tr><td>${esc(x.name)}</td><td>${esc(x.owner_email)}</td><td class="act"><button class="btn sm" data-act="share" data-id="${esc(x.id)}">Manage sharing</button> <button class="btn sm danger" data-act="del" data-id="${esc(x.id)}">Delete</button></td></tr>`).join('')}</table></div></div>` : '';
  shell(`<div class="card"><h2>Add a document</h2><div class="row"><input type="file" id="file" class="grow"><button class="btn" data-act="upload">Upload</button></div>
    <div class="mute" id="prog"></div><div class="row url-row"><input id="uname" placeholder="Link name (optional)" class="grow"><input id="uurl" placeholder="https://&hellip;" class="grow"><button class="btn ghost" data-act="addurl">Save link</button></div>
    <p class="mute">New items are private to you until you share them.</p></div>
    <div class="card"><h2>Owned by me</h2>${owned ? `<div class="scroll"><table><tr><th>Name</th><th>Shared with</th><th></th></tr>${owned}</table></div>` : '<div class="empty">Nothing yet. Upload a file above to get started.</div>'}</div>
    <div class="card"><h2>Shared with me</h2>${shared ? `<div class="scroll"><table><tr><th>Name</th><th>Access</th><th>Time left</th><th></th></tr>${shared}</table></div>` : '<div class="empty">Nobody has shared a document with you yet.</div>'}</div>${all}`, 'docs');
}
function upload() {
  const f = $('#file').files[0]; if (!f) return toast('Choose a file first');
  const x = new XMLHttpRequest(); x.open('POST', '/api/docs');
  x.setRequestHeader('X-Requested-With', 'TrustVault'); x.setRequestHeader('X-Filename', encodeURIComponent(f.name));
  x.upload.onprogress = e => { $('#prog').textContent = 'Uploading ' + Math.round(e.loaded / e.total * 100) + '%'; };
  x.onload = () => { if (x.status === 201) { toast('Uploaded. It is private to you.'); docsView(); } else { let m = 'Upload failed'; try { m = JSON.parse(x.responseText).error; } catch (e) { } $('#prog').textContent = m; } };
  x.onerror = () => { $('#prog').textContent = 'Upload failed. Check your connection.'; };
  x.send(f);
}
async function docPage(id) {
  try {
    const d = await api('GET', '/api/docs/' + id);
    shell(`<div class="card"><h2>${esc(d.name)}</h2><p class="mute">${d.role === 'owner' ? 'You own this document.' : d.role === 'admin' ? 'You are viewing this as an admin.' : 'Shared by ' + esc(d.owner_name) + '. ' + (d.role === 'download' ? 'You can view and download.' : 'View only.')}</p>
      ${d.expires_at !== undefined ? `<p>Your access: ${left(d.expires_at)}</p>` : ''}
      <div class="row">${d.can_view ? `<button class="btn" data-act="open" data-id="${esc(id)}">${d.kind === 'url' ? 'Open link' : 'View'}</button>` : ''}
      ${d.can_download ? `<a class="btn ghost" href="/api/docs/${esc(id)}/download">Download</a>` : ''}
      ${d.role === 'owner' || d.role === 'admin' ? `<button class="btn" data-act="share" data-id="${esc(id)}">Share</button><button class="btn ghost" data-act="docaudit" data-id="${esc(id)}">History</button>` : ''}
      <a href="#/">Back to my documents</a></div></div>`, 'docs');
  } catch (e) {
    shell(`<div class="card"><h2>You need permission</h2><p>This document isn't shared with this account (${esc(me.email)}). The owner can be asked for access.</p>
      <button class="btn" data-act="reqaccess" data-id="${esc(id)}">Request access</button> <a href="#/">Back</a></div>`, 'docs');
  }
}

/* ---------------- modals ---------------- */
function modal(html, wide) { $('#modal').innerHTML = `<div class="back" data-act="closeback"><div class="box ${wide ? 'wide' : ''}" role="dialog">${html}</div></div>`; }
function closeModal() { $('#modal').innerHTML = ''; }
async function openDoc(id) {
  try {
    const d = await api('GET', '/api/docs/' + id);
    if (d.kind === 'url') { const r = await api('GET', `/api/docs/${id}/view`); window.open(r.url, '_blank', 'noopener,noreferrer'); return; }
    const src = `/api/docs/${encodeURIComponent(id)}/view`;
    const probe = await fetch(src, { headers: { Range: 'bytes=0-0' } });
    if (probe.status === 415 || !probe.ok) { const j = await probe.json().catch(() => ({})); return toast(j.error || 'Access denied'); }
    const m = d.mime || '';
    const el = m.startsWith('image/') ? `<img alt="${esc(d.name)}" src="${src}">` : m.startsWith('video/') ? `<video controls src="${src}"></video>` : m.startsWith('audio/') ? `<audio controls src="${src}"></audio>` : `<iframe title="${esc(d.name)}" src="${src}"></iframe>`;
    modal(`<div class="row"><h2 class="grow">${esc(d.name)}</h2><button class="btn ghost" data-act="close">Close</button></div>${el}`, true);
  } catch (e) { toast(e.message); }
}
async function shareModal(id) {
  let d; try { d = await api('GET', '/api/docs/' + id); } catch (e) { return toast(e.message); }
  const link = location.origin + '/#/d/' + id;
  const rows = (d.grants || []).map(g => `<tr><td>${esc(g.name)}<div class="mute">${esc(g.email)}</div></td><td>${permTag(g.perm)}</td><td>${left(g.expires_at)}</td>
    <td class="act"><button class="btn sm danger" data-act="revoke" data-id="${esc(id)}" data-uid="${g.user_id}">Revoke</button></td></tr>`).join('');
  modal(`<div class="row"><h2 class="grow">Share &ldquo;${esc(d.name)}&rdquo;</h2><button class="btn ghost" data-act="close">Done</button></div>
    <div class="row"><input id="semail" type="email" class="grow" placeholder="Person's email"><select id="sperm"><option value="view">Can view</option>${d.kind === 'file' ? '<option value="download">Can view and download</option>' : ''}</select>
    <select id="sdur"><option value="60">1 hour</option><option value="1440">1 day</option><option value="10080" selected>7 days</option><option value="43200">30 days</option><option value="">No expiry</option></select>
    <button class="btn" data-act="doshare" data-id="${esc(id)}">Share</button></div>
    <p class="mute">Access ends automatically when the time is up, or sooner if you revoke it.</p>
    <h3>People with access</h3>${rows ? `<div class="scroll"><table><tr><th>Person</th><th>Access</th><th>Time left</th><th></th></tr>${rows}</table></div>` : '<div class="empty">Only you.</div>'}
    <h3 class="share-link-title">Link</h3><div class="row"><input readonly class="grow" value="${esc(link)}"><button class="btn ghost" data-act="copy" data-v="${esc(link)}">Copy</button></div>
    <p class="mute">The link only works for people you've shared with. Anyone else sees a request-access page and you get a notification.</p>`);
}
async function auditModal(id) {
  try { const r = await api('GET', `/api/docs/${id}/audit`); modal(`<div class="row"><h2 class="grow">History</h2><button class="btn ghost" data-act="close">Close</button></div>${auditTable(r)}`, true); } catch (e) { toast(e.message); }
}
function auditTable(rows) {
  if (!rows.length) return '<div class="empty">No activity yet.</div>';
  return `<div class="scroll"><table><tr><th>#</th><th>When</th><th>Who</th><th>Action</th><th>Document</th><th>Details</th><th>IP</th></tr>${rows.map(r => `<tr><td>${r.id}</td><td>${esc(when(r.ts))}</td><td>${esc(r.actor_email || 'anonymous')}</td>
    <td><span class="tag ${r.action === 'access_denied' ? 'bad' : ''}">${esc(r.action)}</span></td><td>${esc(r.doc_name)}</td><td>${esc(r.detail)}</td><td>${esc(r.ip)}</td></tr>`).join('')}</table></div>`;
}
async function activityView() {
  const rows = await api('GET', '/api/audit');
  shell(`<div class="card"><div class="row"><h2 class="grow">Activity log</h2><button class="btn ghost" data-act="verify">Check log integrity</button></div>
    <p class="mute">${me.is_admin ? 'Every action across TrustVault.' : 'Actions on your documents and your account events.'} Entries are append-only and cryptographically chained.</p><div id="vres"></div>${auditTable(rows)}</div>`, 'act');
}

/* ---------------- notifications ---------------- */
async function loadNotes() {
  try { notes = await api('GET', '/api/notifications'); if (me && !$('#modal .box') && !$('#file')?.files?.length) refreshBell(); } catch (e) { }
}
function refreshBell() { const b = $('.bell'); if (b) b.innerHTML = '&#128276;' + (notes.unread ? `<b>${notes.unread}</b>` : ''); if (notesOpen) { $('.notes')?.remove(); $('.top').insertAdjacentHTML('beforeend', notesPanel()); } }
function notesPanel() {
  const items = notes.items.map(n => {
    const d = n.data || {};
    const actions = n.kind === 'access_request' ? `<div class="row note-actions"><button class="btn sm" data-act="approve" data-id="${esc(d.doc_id)}" data-email="${esc(d.email)}" data-perm="view">Allow view (7 days)</button>
      <button class="btn sm ghost" data-act="approve" data-id="${esc(d.doc_id)}" data-email="${esc(d.email)}" data-perm="download">Allow download (7 days)</button></div>` : '';
    const extra = n.kind === 'access_denied' ? `<small>IP ${esc(d.ip)} &middot; ${esc((d.user_agent || '').slice(0, 70))}</small>` : '';
    return `<div class="note ${n.is_read ? '' : 'new'}">${esc(n.message)}<small>${esc(when(n.ts))}</small>${extra}${actions}</div>`;
  }).join('') || '<div class="note mute">No notifications.</div>';
  return `<div class="notes">${items}</div>`;
}

/* ---------------- actions ---------------- */
const A = {
  tologin: () => authView('login'), tosignup: () => authView('signup'),
  async logout() { try { await api('POST', '/api/logout', {}); } catch (e) { } me = null; notesOpen = false; location.hash = ''; route(); },
  async bell() { notesOpen = !notesOpen; if (notesOpen) { await loadNotes(); route2(); if (notes.unread) { api('POST', '/api/notifications/read', {}).then(() => { notes.unread = 0; }); } } else route2(); },
  upload, close: closeModal, closeback: (d, el, ev) => { if (ev.target === el) closeModal(); },
  open: d => openDoc(d.id), share: d => shareModal(d.id), docaudit: d => auditModal(d.id),
  copy: d => navigator.clipboard.writeText(d.v).then(() => toast('Link copied')),
  async addurl() { try { await api('POST', '/api/docs/url', { name: $('#uname').value, url: $('#uurl').value }); toast('Link saved. It is private to you.'); docsView(); } catch (e) { toast(e.message); } },
  async del(d) { if (!confirm('Delete this document permanently? Everyone loses access.')) return; try { await api('DELETE', '/api/docs/' + d.id); toast('Deleted'); closeModal(); location.hash.startsWith('#/d/') ? location.hash = '#/' : docsView(); } catch (e) { toast(e.message); } },
  async doshare(d) {
    const dur = $('#sdur').value;
    try { await api('POST', `/api/docs/${d.id}/share`, { email: $('#semail').value, permission: $('#sperm').value, duration_minutes: dur ? parseInt(dur, 10) : null }); toast('Shared'); shareModal(d.id); } catch (e) { toast(e.message); }
  },
  async revoke(d) { try { await api('POST', `/api/docs/${d.id}/revoke`, { user_id: parseInt(d.uid, 10) }); toast('Access revoked. It stopped working immediately.'); shareModal(d.id); } catch (e) { toast(e.message); } },
  async approve(d) { try { await api('POST', `/api/docs/${d.id}/share`, { email: d.email, permission: d.perm, duration_minutes: 10080 }); toast('Access granted for 7 days'); } catch (e) { toast(e.message); } },
  async reqaccess(d) { try { const r = await api('POST', `/api/docs/${d.id}/request`, {}); toast(r.message); } catch (e) { toast(e.message); } },
  async verify() { const r = await api('GET', '/api/audit/verify'); $('#vres').innerHTML = r.ok ? `<p class="verify-ok">Log intact: ${r.entries} entries verified.</p>` : `<p class="err">Log has been tampered with at entry #${r.broken_at}.</p>`; }
};
function route2() { const m = $('.top'); if (!m) return route(); $('.notes')?.remove(); if (notesOpen) m.insertAdjacentHTML('beforeend', notesPanel()); refreshBell(); }
document.addEventListener('click', ev => {
  const el = ev.target.closest('[data-act]'); if (!el) return;
  if (el.tagName === 'A' && el.dataset.act !== 'logout' && !el.hasAttribute('href')) ev.preventDefault();
  if (el.dataset.act.startsWith('to')) ev.preventDefault();
  const f = A[el.dataset.act]; if (f) f(el.dataset, el, ev);
});
boot();
