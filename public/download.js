// Download page: check the link, unlock with the password, then hand the browser a
// one-time-ish streaming URL (attachment response, page stays put).
const $ = (s) => document.querySelector(s);
const fid = location.pathname.split('/').filter(Boolean).pop();
const err = $('#err'), submit = $('#submit'), pw = $('#pw');
let busy = false;

const fmt = (b) => {
  if (b < 1024) return `${b} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1, n = b;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
};
const when = (t) => {
  if (!t) return 'never';
  const d = new Date(t), days = (t - Date.now()) / 86400000;
  if (days > 2) return `in ${Math.round(days)} days`;
  if (days > 1 / 24) return `in ${Math.round(days * 24)} hours`;
  return d.toLocaleString();
};
const fail = (title, text) => {
  $('#loading').hidden = true;
  $('#ready').hidden = true;
  $('#gone').hidden = false;
  if (title) $('#goneTitle').textContent = title;
  if (text) $('#goneText').textContent = text;
};

(async () => {
  let info;
  try {
    const r = await fetch(`/api/files/${fid}/info`, { headers: { Accept: 'application/json' } });
    if (!r.ok) {
      const body = await r.json().catch(() => ({}));
      return fail(r.status === 410 ? 'This link has expired' : 'This link is not available', body.error);
    }
    info = await r.json();
  } catch {
    return fail('Could not reach the server', 'Check your connection and reload the page.');
  }
  $('#fname').textContent = info.name;
  $('#fsize').textContent = fmt(info.size);
  $('#fexp').textContent = when(info.expiresAt);
  document.title = `${info.name} · secure-sharing`;
  $('#loading').hidden = true;
  $('#ready').hidden = false;
  pw.focus();
})();

$('#reveal').addEventListener('click', (e) => {
  const hidden = pw.type === 'password';
  pw.type = hidden ? 'text' : 'password';
  e.currentTarget.setAttribute('aria-pressed', String(hidden));
  e.currentTarget.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
});

$('#form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (busy) return;
  err.hidden = true;
  if (!pw.value) {
    err.textContent = 'Enter the password.';
    err.hidden = false;
    return;
  }
  busy = true;
  submit.disabled = true;
  $('#submitLabel').textContent = 'Checking…';
  try {
    const r = await fetch(`/api/files/${fid}/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ password: pw.value }),
    });
    const data = await r.json().catch(() => ({}));
    if (r.ok && data.url) {
      $('#submitLabel').textContent = 'Downloading…';
      location.href = data.url; // attachment response — the page stays here
      setTimeout(() => {
        $('#submitLabel').textContent = 'Unlock and download';
        submit.disabled = false;
        busy = false;
      }, 1500);
      return;
    }
    err.textContent = data.error || (r.status === 410 ? 'This link has expired.' : 'Could not unlock the file.');
    err.hidden = false;
    if (data.attemptsLeft === 0) err.textContent += ' The link is locked for a few minutes.';
  } catch {
    err.textContent = 'Network error — try again.';
    err.hidden = false;
  }
  $('#submitLabel').textContent = 'Unlock and download';
  submit.disabled = false;
  busy = false;
});
