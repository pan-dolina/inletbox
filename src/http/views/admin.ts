import { formatSize } from '../../config.js';
import type { Config } from '../../config.js';
import { translator, type Lang, type Translator } from '../../i18n.js';
import type { AuditRow } from '../../services/audit.js';
import type { Role } from '../../services/auth.js';
import type { CaseMember, UserSummary } from '../../services/users.js';
import type { Case, CaseSummary } from '../../services/cases.js';
import { KEY_DAYS, type DownloadKeyView } from '../../services/downloadKeys.js';
import type { AdminFileView } from '../../services/files.js';
import type { CaseArchiveView } from '../../services/archive.js';
import type { Link, LinkUsage } from '../../services/links.js';
import { linkState } from '../../services/links.js';
import { fmtDate, html, layout, raw, tHtml, type SafeHtml } from '../html.js';

export interface AdminViewContext { lang: Lang; csrfToken: string; username: string; path: string; role: Role; userId: string }

export function adminNav(v: AdminViewContext): SafeHtml {
  const t = translator(v.lang);
  return html`<nav class="nav">
    <a href="/admin">${t('nav.cases')}</a>
    ${v.role === 'admin' ? html`<a href="/admin/users">${t('nav.users')}</a>
    <a href="/admin/audit">${t('nav.audit')}</a>` : ''}
    <a href="/admin/security">${t('nav.security')}</a>
    <span class="muted">${v.username}</span>
    <form method="post" action="/admin/logout" class="inline"><input type="hidden" name="_csrf" value="${v.csrfToken}"><button class="btn btn-link" type="submit">${t('nav.logout')}</button></form>
  </nav>`;
}

function flash(msg?: string, kind: 'error' | 'ok' = 'error'): SafeHtml {
  return msg ? html`<div class="flash flash-${kind}">${msg}</div>` : html``;
}

/** Public root: no case/link context here, so there is nothing useful to show or redirect to. */
export function homePage(lang: Lang): string {
  const t = translator(lang);
  return layout({
    lang, title: t('home.title'), path: '/',
    body: html`<section class="card narrow"><h1>${t('home.title')}</h1><p>${t('home.message')}</p></section>`,
  });
}

export function loginPage(lang: Lang, opts: { error?: string }): string {
  const t = translator(lang);
  return layout({
    lang, title: t('login.title'), path: '/admin/login',
    body: html`<section class="card narrow">
      <h1>${t('login.title')}</h1>
      ${flash(opts.error)}
      <form method="post" action="/admin/login">
        <label>${t('login.username')} <input name="username" required autocomplete="username" autofocus></label>
        <label>${t('login.password')} <input name="password" type="password" required autocomplete="current-password"></label>
        <button class="btn btn-primary" type="submit">${t('login.submit')}</button>
      </form>
    </section>`,
  });
}

export function casesPage(v: AdminViewContext, cases: CaseSummary[], opts: { error?: string } = {}): string {
  const t = translator(v.lang);
  return layout({
    lang: v.lang, title: t('nav.cases'), nav: adminNav(v), path: v.path,
    body: html`
      <section class="card">
        <h1>${t('cases.new')}</h1>
        ${flash(opts.error)}
        <form method="post" action="/admin/cases" class="row">
          <input type="hidden" name="_csrf" value="${v.csrfToken}">
          <label class="grow">${t('cases.name')} <input name="name" required maxlength="200" placeholder="${t('cases.name_placeholder')}"></label>
          <label class="grow">${t('cases.description_optional')} <input name="description" maxlength="5000"></label>
          <button class="btn btn-primary" type="submit">${t('common.create')}</button>
        </form>
      </section>
      <section class="card">
        <h1>${t('cases.list')}</h1>
        ${cases.length === 0 ? html`<p class="muted">${t(v.role === 'admin' ? 'cases.empty' : 'cases.empty_assigned')}</p>` : html`
        <table>
          <thead><tr><th>${t('cases.col.name')}</th><th>${t('cases.col.status')}</th><th>${t('cases.col.links')}</th><th>${t('cases.col.files')}</th><th>${t('cases.col.size')}</th><th>${t('cases.col.created')}</th></tr></thead>
          <tbody>
          ${cases.map((c) => html`<tr>
            <td><a href="/admin/cases/${c.id}">${c.name}</a></td>
            <td><span class="badge badge-${c.status}">${t(c.status === 'open' ? 'case.open' : 'case.closed')}</span></td>
            <td>${c.link_count}</td><td>${c.file_count}</td><td>${formatSize(c.total_bytes)}</td><td>${fmtDate(c.created_at, v.lang)}</td>
          </tr>`)}
          </tbody>
        </table>`}
      </section>`,
  });
}

export interface CasePageData {
  case: Case;
  links: Array<Link & LinkUsage>;
  files: AdminFileView[];
  /** Download keys that still work. */
  keys: DownloadKeyView[];
  /** Where this request came from: what a new download key is tied to. */
  clientIp: string;
  cfg: Config;
  /** People assigned to the case, and (for an administrator) who else could be. */
  members: CaseMember[];
  assignable: CaseMember[];
  /** Null when no archive is configured. */
  archive: CaseArchiveView | null;
  newLink?: { label: string; url: string };
  /** A download key just created, shown this once. */
  newKey?: string;
  error?: string;
  ok?: string;
}

function fileStatus(t: Translator, status: string): string {
  const key = `files.status.${status}` as Parameters<Translator>[0];
  return t(key) === key ? status : t(key);
}

export function casePage(v: AdminViewContext, d: CasePageData): string {
  const t = translator(v.lang);
  const c = d.case;
  const csrf = html`<input type="hidden" name="_csrf" value="${v.csrfToken}">`;
  return layout({
    lang: v.lang, title: c.name, nav: adminNav(v), path: v.path,
    scripts: ['/static/admin.js'],
    body: html`
      <p><a href="/admin">${t('common.back_to_cases')}</a></p>
      <section class="card">
        <div class="row space-between">
          <h1>${c.name} <span class="badge badge-${c.status}">${t(c.status === 'open' ? 'case.open' : 'case.closed')}</span></h1>
          <form method="post" action="/admin/cases/${c.id}/status" class="inline">${csrf}
            <input type="hidden" name="status" value="${c.status === 'open' ? 'closed' : 'open'}">
            <button class="btn" type="submit">${t(c.status === 'open' ? 'case.close' : 'case.reopen')}</button>
          </form>
        </div>
        ${flash(d.error)}${flash(d.ok, 'ok')}
        <form method="post" action="/admin/cases/${c.id}" class="row">${csrf}
          <label class="grow">${t('cases.name')} <input name="name" value="${c.name}" required maxlength="200"></label>
          <label class="grow">${t('cases.description')} <input name="description" value="${c.description}" maxlength="5000"></label>
          <button class="btn" type="submit">${t('common.save')}</button>
        </form>
        <p class="muted small">${tHtml(v.lang, 'case.meta', { id: c.id, date: fmtDate(c.created_at, v.lang) })}</p>
      </section>

      ${d.newLink ? html`<section class="card highlight">
        <h2>${t('case.new_link.title', { label: d.newLink.label })}</h2>
        <p><strong>${t('case.new_link.copy_now')}</strong> ${t('case.new_link.intro')}</p>
        <div class="copy-row"><input class="mono" readonly value="${d.newLink.url}" data-copy-source><button class="btn" type="button" data-copy>${t('common.copy')}</button></div>
      </section>` : ''}

      <section class="card">
        <h2>${t('links.title')}</h2>
        <p class="muted small">${t('links.intro')}</p>
        <details ${c.status === 'open' ? 'open' : ''}>
          <summary>${t('links.generate')}</summary>
          <form method="post" action="/admin/cases/${c.id}/links" class="grid">${csrf}
            <label>${t('links.label')} <input name="label" required maxlength="200" placeholder="${t('links.label_placeholder')}"></label>
            <label>${t('links.expires')} <input name="expires_at" type="datetime-local"></label>
            <label>${t('links.max_file', { max: formatSize(d.cfg.maxFileBytes) })} <input name="max_file_size" placeholder="${t('links.max_file_placeholder')}"></label>
            <label>${t('links.max_files')} <input name="max_files" type="number" min="1" step="1"></label>
            <label>${t('links.max_total')} <input name="max_total_size" placeholder="${t('links.max_total_placeholder')}"></label>
            <div><button class="btn btn-primary" type="submit" ${c.status !== 'open' ? 'disabled' : ''}>${t('links.submit')}</button></div>
          </form>
        </details>
        ${d.links.length === 0 ? html`<p class="muted">${t('links.empty')}</p>` : html`
        <table>
          <thead><tr><th>${t('links.col.recipient')}</th><th>${t('links.col.state')}</th><th>${t('links.col.expires')}</th><th>${t('links.col.limits')}</th><th>${t('links.col.usage')}</th><th>${t('links.col.last_used')}</th><th></th></tr></thead>
          <tbody>${d.links.map((l) => {
            const state = linkState(l, c);
            return html`<tr>
              <td>${l.label}<br><span class="muted small mono">${l.token_hint}…</span></td>
              <td><span class="badge badge-${state}">${t(`links.state.${state}`)}</span></td>
              <td>${l.expires_at ? fmtDate(l.expires_at, v.lang) : t('common.unlimited')}</td>
              <td class="small">${t('links.limit.file', { max: formatSize(Math.min(d.cfg.maxFileBytes, l.max_file_bytes ?? d.cfg.maxFileBytes)) })}<br>
                ${l.max_files != null ? html`${t('links.limit.files', { n: l.max_files })}<br>` : ''}
                ${l.max_total_bytes != null ? t('links.limit.total', { max: formatSize(l.max_total_bytes) }) : ''}</td>
              <td class="small">${t('links.usage', { n: l.file_count, size: formatSize(l.used_bytes) })}${l.uploading_count > 0 ? html`<br>${t('links.usage_in_progress', { n: l.uploading_count, size: formatSize(l.reserved_bytes) })}` : ''}</td>
              <td>${fmtDate(l.last_used_at, v.lang)}</td>
              <td>${l.revoked_at ? '' : html`<form method="post" action="/admin/links/${l.id}/revoke" class="inline" data-confirm="${t('links.revoke_confirm', { label: l.label })}">${csrf}<button class="btn btn-danger" type="submit">${t('links.revoke')}</button></form>`}</td>
            </tr>`;
          })}</tbody>
        </table>`}
      </section>

      <section class="card">
        <h2>${t('files.title')}</h2>
        ${d.files.length === 0 ? html`<p class="muted">${t('files.empty')}</p>` : html`
        <table>
          <thead><tr><th>${t('files.col.name')}</th><th>${t('files.col.recipient')}</th><th>${t('files.col.size')}</th><th>${t('files.col.status')}</th><th>${t('files.col.uploaded')}</th><th>SHA-256</th><th></th></tr></thead>
          <tbody>${d.files.map((f) => html`<tr>
            <td class="filename">${f.original_name}</td>
            <td>${f.link_label}</td>
            <td>${f.size != null ? formatSize(f.size) : f.declared_size != null ? html`<span class="muted">${t('files.declared', { size: formatSize(f.declared_size) })}</span>` : '—'}</td>
            <td><span class="badge badge-${f.status}">${fileStatus(t, f.status)}</span>${f.archive_key && f.status === 'complete' ? html` <span class="badge badge-archived" title="${t('archive.badge_title')}">${t('archive.badge')}</span>` : ''}</td>
            <td>${fmtDate(f.completed_at ?? f.created_at, v.lang)}</td>
            <td class="mono small">${f.sha256 ? f.sha256.slice(0, 12) + '…' : '—'}</td>
            <td class="nowrap">
              ${f.status === 'complete' ? html`<a class="btn" href="/admin/files/${f.id}/download">${t('files.download')}</a> ` : ''}
              ${['complete', 'missing'].includes(f.status) ? html`<form method="post" action="/admin/files/${f.id}/delete" class="inline" data-confirm="${t('files.delete_confirm', { name: f.original_name })}">${csrf}<button class="btn btn-danger" type="submit">${t('files.delete')}</button></form>` : ''}
            </td>
          </tr>`)}</tbody>
        </table>`}
        <p class="muted small">${t('files.untrusted')}</p>
      </section>

      ${archiveSection(v, d)}

      ${syncSection(v, d)}

      ${membersSection(v, d)}`,
  });
}

/** Moving a closed case to the external archive, and how far that has got. */
function archiveSection(v: AdminViewContext, d: CasePageData): SafeHtml | string {
  const a = d.archive;
  if (!a) return '';
  const t = translator(v.lang);
  const c = d.case;
  const left = a.files - a.archived;
  const progress = t('archive.progress', { done: String(a.archived), total: String(a.files), size: formatSize(a.archivedBytes), totalSize: formatSize(a.bytes) });
  let body: SafeHtml | string;
  if (a.state === 'running') {
    body = html`<p><span class="badge badge-uploading">${t('archive.state.running')}</span> ${progress}</p><p class="muted small">${t('archive.running_hint')}</p>`;
  } else if (a.files > 0 && left === 0) {
    body = html`<p><span class="badge badge-archived">${t('archive.badge')}</span> ${t('archive.all_done', { size: formatSize(a.bytes) })}</p>`;
  } else if (c.status !== 'closed') {
    body = html`<p class="muted">${a.archived ? html`${progress} ` : ''}${t('archive.close_first')}</p>`;
  } else if (a.files === 0) {
    body = html`<p class="muted">${t('archive.no_files')}</p>`;
  } else if (v.role !== 'admin') {
    body = html`<p class="muted">${a.archived ? html`${progress} ` : ''}${t('archive.admins_only')}</p>`;
  } else {
    body = html`${a.archived ? html`<p>${progress}</p>` : ''}
      <form method="post" action="/admin/cases/${c.id}/archive"><input type="hidden" name="_csrf" value="${v.csrfToken}">
        <p>${t('archive.explain', { count: String(left), size: formatSize(a.bytes - a.archivedBytes) })}</p>
        <label class="check"><input type="checkbox" name="confirm" value="yes" required> <span>${t('archive.confirm')}</span></label>
        <button class="btn btn-primary" type="submit">${t(a.state === 'failed' ? 'archive.retry' : 'archive.start')}</button>
      </form>`;
  }
  return html`<section class="card" id="archive">
    <h2>${t('archive.title')}</h2>
    ${a.state === 'failed' ? html`<p class="flash flash-error">${t('archive.failed', { error: a.error ?? '' })}</p>` : ''}
    ${body}
  </section>`;
}

/** Fetching the whole case with a program: download keys, and the commands for a new one. */
function syncSection(v: AdminViewContext, d: CasePageData): SafeHtml {
  const t = translator(v.lang);
  const csrf = html`<input type="hidden" name="_csrf" value="${v.csrfToken}">`;
  // The key travels in a curl config file, never in a command: a command line ends up in the
  // shell history and in the process list. One text for sh, cmd and PowerShell.
  // The site may answer on IPv4 and IPv6; both programs must use the one the browser used, or
  // they would arrive from an address the key is not tied to.
  const ipv4 = !d.clientIp.includes(':');
  const keyFile = d.newKey ? [
    `url = "${d.cfg.publicUrl}/api/sync/aria2"`, `header = "Authorization: Bearer ${d.newKey}"`, 'output = "inletbox.aria2"', ipv4 ? 'ipv4' : 'ipv6', 'fail', 'show-error', '',
  ].join('\n') : '';
  const commands = [
    'curl --config inletbox-key.txt',
    `aria2c --input-file=inletbox.aria2 --continue=true --auto-file-renaming=false --max-concurrent-downloads=2 --split=4 --max-connection-per-server=4${ipv4 ? ' --disable-ipv6=true' : ''}`,
  ].join('\n');
  const complete = d.files.filter((f) => f.status === 'complete');
  return html`<section class="card${d.newKey ? ' highlight' : ''}" id="sync">
    <h2>${t('sync.title')}</h2>
    <p class="muted small">${t('sync.intro')}</p>
    ${d.newKey ? html`<p>${t('sync.created')}</p>
      <p><a class="btn btn-primary" download="inletbox-key.txt" href="data:text/plain;charset=utf-8,${encodeURIComponent(keyFile)}">${t('sync.key_file')}</a></p>
      <div class="snippet"><div class="snippet-head"><button class="btn btn-small" type="button" data-copy>${t('common.copy')}</button></div><pre data-copy-source>${commands}</pre></div>` : ''}
    ${d.keys.length ? html`<table>
      <thead><tr><th>${t('sync.created_by')}</th><th>${t('cases.col.created')}</th><th>${t('links.col.expires')}</th><th>${t('links.col.last_used')}</th><th>${t('sessions.ip')}</th><th>${t('cases.col.files')}</th><th></th></tr></thead>
      <tbody>${d.keys.map((k) => html`<tr>
        <td>${k.username}</td><td>${fmtDate(k.created_at, v.lang)}</td><td>${fmtDate(k.expires_at, v.lang)}</td><td>${fmtDate(k.last_used_at, v.lang)}</td><td class="mono">${k.ip ?? ''}</td><td>${k.selected ? k.file_count : t('sync.all_files')}</td>
        <td><form method="post" action="/admin/download-keys/${k.id}/revoke" class="inline" data-confirm="${t('sync.revoke_confirm')}">${csrf}<button class="btn btn-danger" type="submit">${t('links.revoke')}</button></form></td>
      </tr>`)}</tbody>
    </table>` : ''}
    <p class="muted small">${t('sync.ip_note', { ip: d.clientIp })}</p>
    <form method="post" action="/admin/cases/${d.case.id}/download-keys">${csrf}
      ${complete.length ? html`<details>
        <summary>${t('sync.only_selected')}</summary>
        <p class="muted small">${t('sync.select_hint')}</p>
        <ul class="file-picks">${complete.map((f) => html`<li><label><input type="checkbox" name="files" value="${f.id}"> <span>${f.original_name}</span> <span class="muted small">${f.size === null ? '' : formatSize(f.size)} · ${fmtDate(f.completed_at, v.lang)}</span></label></li>`)}</ul>
      </details>` : ''}
      <div class="row">
        <label>${t('sync.days')} <select name="days">${KEY_DAYS.map((n) => html`<option value="${n}"${n === 3 ? html` selected` : ''}>${n}</option>`)}</select></label>
        <button class="btn" type="submit">${t('sync.create')}</button>
      </div>
    </form>
  </section>`;
}

/**
 * Who works on the case. Everyone who can open the case sees the list and can
 * assign or unassign other users (not themselves). Administrators are never
 * listed — they see every case anyway.
 */
function membersSection(v: AdminViewContext, d: CasePageData): SafeHtml {
  const t = translator(v.lang);
  const csrf = html`<input type="hidden" name="_csrf" value="${v.csrfToken}">`;
  const admin = v.role === 'admin';
  return html`<section class="card">
    <h2>${t('members.title')}</h2>
    <p class="muted small">${t('members.intro')}</p>
    ${d.members.length === 0 ? html`<p class="muted">${t('members.empty')}</p>` : html`<ul class="members">${d.members.map((m) => html`<li>
      <span>${m.username}</span>
      ${m.disabled_at ? html`<span class="badge badge-disabled">${t('users.status.disabled')}</span>` : ''}
      ${m.id !== v.userId ? html`<form method="post" action="/admin/cases/${d.case.id}/members/${m.id}/remove" class="inline" data-confirm="${t('members.remove_confirm', { username: m.username })}">${csrf}<button class="btn" type="submit">${t('members.remove')}</button></form>` : ''}
    </li>`)}</ul>`}
    ${d.assignable.length ? html`<form method="post" action="/admin/cases/${d.case.id}/members" class="row">${csrf}
      <label class="grow">${t('members.user')} <select name="user_id" required>
        ${d.assignable.map((u) => html`<option value="${u.id}">${u.username}</option>`)}
      </select></label>
      <button class="btn btn-primary" type="submit">${t('members.add')}</button>
    </form>` : admin
      ? html`<p class="muted small">${raw(t('members.none_assignable', { link: '<a href="/admin/users">' + t('nav.users') + '</a>' }))}</p>`
      : html`<p class="muted small">${t('members.none_assignable_user')}</p>`}
  </section>`;
}

export interface UsersPageData {
  users: UserSummary[];
  /** A password just issued, shown this once. */
  issued?: { username: string; password: string; reset: boolean };
  error?: string;
  ok?: string;
}

function userStatus(t: Translator, u: UserSummary): SafeHtml {
  if (u.disabled_at) return html`<span class="badge badge-disabled">${t('users.status.disabled')}</span>`;
  if (u.must_change_password) return html`<span class="badge badge-pending">${t('users.status.must_change')}</span>`;
  return html`<span class="badge badge-active">${t('users.status.active')}</span>`;
}

export function usersPage(v: AdminViewContext, d: UsersPageData): string {
  const t = translator(v.lang);
  const csrf = html`<input type="hidden" name="_csrf" value="${v.csrfToken}">`;
  const action = (u: UserSummary, path: string, label: string, opts: { danger?: boolean; confirm?: string; field?: [string, string] } = {}) => html`<form method="post" action="/admin/users/${u.id}/${path}" class="inline"${opts.confirm ? html` data-confirm="${opts.confirm}"` : ''}>${csrf}${opts.field ? html`<input type="hidden" name="${opts.field[0]}" value="${opts.field[1]}">` : ''}<button class="btn${opts.danger ? ' btn-danger' : ''}" type="submit">${label}</button></form>`;
  return layout({
    lang: v.lang, title: t('nav.users'), nav: adminNav(v), path: v.path,
    scripts: ['/static/admin.js'],
    body: html`
      <section class="card">
        <h1>${t('users.new')}</h1>
        ${flash(d.error)}${flash(d.ok, 'ok')}
        <form method="post" action="/admin/users" class="row">${csrf}
          <label class="grow">${t('users.username')} <input name="username" required maxlength="64" autocomplete="off" spellcheck="false" placeholder="${t('users.username_placeholder')}"></label>
          <label>${t('users.role')} <select name="role">
            <option value="user" selected>${t('users.role.user')}</option>
            <option value="admin">${t('users.role.admin')}</option>
          </select></label>
          <button class="btn btn-primary" type="submit">${t('common.create')}</button>
        </form>
        <p class="muted small">${t('users.roles_hint')}</p>
      </section>

      ${d.issued ? html`<section class="card highlight">
        <h2>${t(d.issued.reset ? 'users.issued.reset_title' : 'users.issued.title', { username: d.issued.username })}</h2>
        <p><strong>${t('users.issued.copy_now')}</strong> ${t('users.issued.intro')}</p>
        <div class="copy-row"><input class="mono" readonly value="${d.issued.password}" data-copy-source><button class="btn" type="button" data-copy>${t('common.copy')}</button></div>
      </section>` : ''}

      <section class="card">
        <h1>${t('users.list')}</h1>
        <div class="table-scroll">
        <table>
          <thead><tr><th>${t('users.col.username')}</th><th>${t('users.role')}</th><th>${t('users.col.status')}</th><th>${t('users.col.totp')}</th><th>${t('users.col.cases')}</th><th>${t('users.col.last_login')}</th><th></th></tr></thead>
          <tbody>${d.users.map((u) => {
            const self = u.id === v.userId;
            return html`<tr>
              <td>${u.username}${self ? html` <span class="muted small">(${t('users.you')})</span>` : ''}</td>
              <td><span class="badge badge-role-${u.role}">${t(u.role === 'admin' ? 'users.role.admin' : 'users.role.user')}</span></td>
              <td>${userStatus(t, u)}</td>
              <td>${t(u.totp_enabled ? 'security.enabled' : 'security.disabled')}</td>
              <td>${u.role === 'admin' ? html`<span class="muted">${t('users.all_cases')}</span>` : u.case_count}</td>
              <td>${fmtDate(u.last_login_at, v.lang)}</td>
              <td><div class="actions">${self ? html`<a href="/admin/security">${t('nav.security')}</a>` : html`
                ${action(u, 'role', t(u.role === 'admin' ? 'users.make_user' : 'users.make_admin'), { field: ['role', u.role === 'admin' ? 'user' : 'admin'], confirm: t('users.role_confirm', { username: u.username }) })}
                ${action(u, 'password', t('users.reset_password'), { confirm: t('users.reset_password_confirm', { username: u.username }) })}
                ${u.totp_enabled ? action(u, 'totp', t('users.reset_totp'), { confirm: t('users.reset_totp_confirm', { username: u.username }) }) : ''}
                ${u.disabled_at ? action(u, 'enable', t('users.enable')) : action(u, 'disable', t('users.disable'), { confirm: t('users.disable_confirm', { username: u.username }) })}
                ${action(u, 'delete', t('users.delete'), { danger: true, confirm: t('users.delete_confirm', { username: u.username }) })}`}
              </div></td>
            </tr>`;
          })}</tbody>
        </table>
        </div>
      </section>`,
  });
}

export function auditPage(v: AdminViewContext, rows: AuditRow[]): string {
  const t = translator(v.lang);
  return layout({
    lang: v.lang, title: t('nav.audit'), nav: adminNav(v), path: v.path,
    body: html`<section class="card">
      <h1>${t('audit.title', { n: rows.length })}</h1>
      <!-- Opaque ids and a raw JSON details blob are both unbounded, so every wide cell
           has to be breakable and the table scrolls inside its card rather than pushing
           the page sideways. -->
      <div class="table-scroll">
      <table class="small audit">
        <thead><tr><th>${t('audit.col.time')}</th><th>${t('audit.col.actor')}</th><th>${t('audit.col.action')}</th><th>${t('audit.col.case')}</th><th>${t('audit.col.link')}</th><th>${t('audit.col.file')}</th><th>${t('audit.col.ip')}</th><th>${t('audit.col.details')}</th></tr></thead>
        <tbody>${rows.map((r) => html`<tr>
          <td class="nowrap">${fmtDate(r.ts, v.lang)}</td><td class="id">${r.actor_name ? html`${r.actor_name}<br><span class="muted">${r.actor_id}</span>` : html`${r.actor_type}:${r.actor_id ?? '-'}`}</td><td>${r.action}</td>
          <td class="mono id">${r.case_id ? html`<a href="/admin/cases/${r.case_id}">${r.case_id}</a>` : ''}</td>
          <td class="mono id">${r.link_id ?? ''}</td><td class="mono id">${r.file_id ?? ''}</td><td class="nowrap">${r.ip ?? ''}</td>
          <td class="mono details">${r.details ? html`<span>${r.details}</span>` : ''}</td>
        </tr>`)}</tbody>
      </table>
      </div>
    </section>`,
  });
}

export function errorPage(lang: Lang, title: string, message: string, status = 404, path = '/', homeHref = '/'): { status: number; body: string } {
  const t = translator(lang);
  return { status, body: layout({ lang, title, path, body: html`<section class="card narrow"><h1>${title}</h1><p>${message}</p><p><a href="${homeHref}">${t('common.home')}</a></p></section>` }) };
}

export { raw };
