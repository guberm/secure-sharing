// Upload page. Upload progress needs XHR (fetch has no upload progress without duplex streams).
const $ = (s) => document.querySelector(s);
const form = $('#form'), fileInput = $('#file'), drop = $('#drop');
const chip = $('#chip'), chipName = $('#chipName'), chipSize = $('#chipSize');
const pw = $('#pw'), err = $('#err'), bar = $('#bar'), barFill = $('#barFill');
const submit = $('#submit'), submitLabel = $('#submitLabel');
const result = $('#result'), link = $('#link');

const fmt = (b) => {
  if (b < 1024) return `${b} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1, n = b;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
};
const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

// The limit comes from the server: the edge in front of it (Cloudflare) caps bodies at 100 MB,
// so promising more than the server accepts just hangs the bar for a few hundred MB.
let LIMIT = 100 * 1024 ** 2;
fetch('/healthz').then((r) => r.json()).then((d) => {
  if (!d.maxBytes) return;
  LIMIT = d.maxBytes;
  $('#dropSub').textContent = `Up to ${fmt(LIMIT)}`;
}).catch(() => {});

function checkSize(file) {
  if (file.size <= LIMIT) return true;
  showError(`${file.name} is ${fmt(file.size)} — the limit is ${fmt(LIMIT)}.`);
  return false;
}

function showError(message) {
  err.textContent = message;
  err.hidden = false;
}

function pickFile(file) {
  if (!file || !checkSize(file)) return;
  Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
  chipName.textContent = file.name;
  chipSize.textContent = fmt(file.size);
  chip.hidden = false;
  drop.hidden = true;
  err.hidden = true;
  fileInput.required = false;
  if (!pw.value) suggest();
}

fileInput.addEventListener('change', () => pickFile(fileInput.files[0]));
['dragenter', 'dragover'].forEach((e) => drop.addEventListener(e, (ev) => {
  ev.preventDefault(); drop.classList.add('over');
}));
['dragleave', 'drop'].forEach((e) => drop.addEventListener(e, (ev) => {
  ev.preventDefault(); drop.classList.remove('over');
}));
drop.addEventListener('drop', (ev) => pickFile(ev.dataTransfer.files[0]));
$('#clearFile').addEventListener('click', () => {
  Object.defineProperty(fileInput, 'files', { value: [], configurable: true });
  fileInput.required = true;
  chip.hidden = true;
  drop.hidden = false;
});

function suggest() {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  pw.value = [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
  pw.type = 'text';
  $('#reveal').setAttribute('aria-pressed', 'true');
  $('#reveal').setAttribute('aria-label', 'Hide password');
}
$('#generate').addEventListener('click', suggest);
$('#reveal').addEventListener('click', (e) => {
  const hidden = pw.type === 'password';
  pw.type = hidden ? 'text' : 'password';
  e.currentTarget.setAttribute('aria-pressed', String(hidden));
  e.currentTarget.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
});

form.addEventListener('submit', (ev) => {
  ev.preventDefault();
  err.hidden = true;
  const file = fileInput.files[0];
  if (!file) return showError('Choose a file first.');
  if (!checkSize(file)) return;
  if (pw.value.length < 8) return showError('The password needs at least 8 characters.');

  const xhr = new XMLHttpRequest();
  xhr.open('PUT', '/api/files');
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');
  xhr.setRequestHeader('x-name', b64(file.name));
  xhr.setRequestHeader('x-password', b64(pw.value));
  xhr.setRequestHeader('x-expires-in', $('#ttl').value);
  xhr.setRequestHeader('x-max-downloads', $('#maxdl').value);
  xhr.setRequestHeader('Accept', 'application/json');

  submit.disabled = true;
  submitLabel.textContent = 'Encrypting…';
  bar.hidden = false;
  barFill.style.setProperty('--p', '0%');

  xhr.upload.addEventListener('progress', (e) => {
    if (!e.lengthComputable) return;
    const pct = Math.round((e.loaded / e.total) * 100);
    barFill.style.setProperty('--p', `${pct}%`);
    submitLabel.textContent = pct >= 100 ? 'Encrypting…' : `Uploading ${pct}%`;
  });

  const done = (fn) => () => { submit.disabled = false; submitLabel.textContent = 'Encrypt and create link'; fn(); };

  xhr.addEventListener('load', done(() => {
    let data = {};
    try { data = JSON.parse(xhr.responseText); } catch {}
    if (xhr.status === 201) {
      form.hidden = true;
      result.hidden = false;
      link.value = `${location.origin}${data.url}`;
      $('#rExp').textContent = new Date(data.expiresAt).toLocaleString();
      $('#rDl').textContent = data.maxDownloads ? `${data.maxDownloads}×` : 'unlimited';
      bar.hidden = true;
      result.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      link.focus();
      link.select();
    } else {
      bar.hidden = true;
      showError(data.error || (xhr.status === 413 ? `Too large — files up to ${fmt(LIMIT)} only.` : `Upload failed (${xhr.status}).`));
    }
  }));
  xhr.addEventListener('error', done(() => {
    bar.hidden = true;
    showError('Network error — the file was not uploaded.');
  }));
  xhr.send(file);
});

$('#copy').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  try {
    await navigator.clipboard.writeText(link.value);
  } catch {
    link.select();
    document.execCommand('copy');
  }
  btn.textContent = 'Copied';
  setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
});

$('#again').addEventListener('click', () => {
  form.reset();
  Object.defineProperty(fileInput, 'files', { value: [], configurable: true });
  fileInput.required = true;
  chip.hidden = true;
  drop.hidden = false;
  pinit();
  result.hidden = true;
  form.hidden = false;
  pw.type = 'password';
});

function pinit() {
  pw.value = '';
  bar.hidden = true;
  err.hidden = true;
}
pinit();
