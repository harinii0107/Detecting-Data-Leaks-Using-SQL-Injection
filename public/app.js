const $ = (selector) => document.querySelector(selector);

// Only textContent is used to show data, so user input can never run as HTML (XSS-safe)
function say(form, message, ok) {
  const out = form.querySelector('output');
  out.textContent = message;
  out.className = ok ? 'ok' : 'bad';
}

function record(message) {
  const item = document.createElement('li');
  item.textContent = `${new Date().toLocaleTimeString()}  ${message}`;
  $('#activity').prepend(item);
}

async function api(path, options = {}) {
  try {
    const res = await fetch(`/api${path}`, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...options.headers }
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  } catch {
    return { ok: false, status: 0, data: { error: 'Cannot reach the server. Please try again.' } };
  }
}

const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body) });
const problem = (data) => data.message || data.error || 'Request failed.';

async function refreshStatus() {
  const health = await api('/health');
  $('#status').textContent = health.ok ? 'System online' : 'System unavailable';
  $('#status').className = `status ${health.ok ? 'ok' : 'bad'}`;
  const stats = await api('/data/stats');
  if (stats.ok) {
    $('#stat-total').textContent = stats.data.total;
    $('#stat-blocked').textContent = stats.data.blocked;
  }
}

// Runs a form action with the buttons disabled to stop double submits
function onSubmit(id, action) {
  $(id).addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.target;
    const buttons = form.querySelectorAll('button:not([type=button])');
    buttons.forEach((b) => (b.disabled = true));
    say(form, 'Working…', true);
    await action(form, event.submitter);
    buttons.forEach((b) => (b.disabled = false));
    refreshStatus();
  });
}

document.querySelectorAll('[data-attack]').forEach((button) =>
  button.addEventListener('click', () => ($('#attack').value = button.dataset.attack))
);

onSubmit('#attack-form', async (form) => {
  const value = $('#attack').value;
  const { status, data } = await post('/auth/login', { username: value, password: 'anything' });
  const blocked = status === 403;
  let message = problem(data);
  if (blocked) message = 'Blocked: SQL injection attempt detected.';
  else if (status === 401) message = 'Not flagged. The login was simply rejected.';
  say(form, message, blocked);
  $('#response').textContent = `HTTP ${status}\n${JSON.stringify(data, null, 2)}`;
  record(`${blocked ? 'Blocked' : 'Not flagged'}: ${value}`);
});

onSubmit('#register-form', async (form) => {
  const body = Object.fromEntries(new FormData(form));
  const { ok, data } = await post('/auth/register', body);
  say(form, ok ? 'Account created. Password hashed, email encrypted.' : problem(data), ok);
});

onSubmit('#login-form', async (form) => {
  const body = Object.fromEntries(new FormData(form));
  const { ok, data } = await post('/auth/login', body);
  say(form, ok ? `Welcome, ${data.user.username} (${data.user.email}).` : problem(data), ok);
});

function showTable(rows) {
  const table = $('#admin-table');
  table.replaceChildren();
  if (!rows.length) return;
  const addRow = (cells, tag) => {
    const row = table.insertRow();
    cells.forEach((value) => {
      const cell = document.createElement(tag);
      cell.textContent = value;
      row.append(cell);
    });
  };
  addRow(Object.keys(rows[0]), 'th');
  rows.forEach((r) => addRow(Object.values(r), 'td'));
}

onSubmit('#admin-form', async (form, button) => {
  const view = button?.value || 'threats';
  const { ok, data } = await api(`/data/${view}`, { headers: { 'x-capability-code': $('#code').value } });
  const rows = ok ? data[view] : [];
  showTable(rows);
  say(form, ok ? `${rows.length} record(s).` : problem(data), ok);
});

refreshStatus();

// Simple page switching using the #name in the address bar
const views = [...document.querySelectorAll('.view')];
function route() {
  const current = views.find((v) => `#${v.id}` === location.hash) || views[0];
  views.forEach((v) => (v.hidden = v !== current));
  document.querySelectorAll('nav a').forEach((a) => {
    if (a.hash === `#${current.id}`) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', route);
route();
