const toggle = document.querySelector('[data-password-toggle]');
if (toggle) {
  const password = document.getElementById('password');
  toggle.hidden = false;
  toggle.addEventListener('click', () => {
    const hidden = password.type === 'password';
    password.type = hidden ? 'text' : 'password';
    toggle.setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
    toggle.querySelector('img').src = hidden ? '/assets/icons/eye-off.svg' : '/assets/icons/eye.svg';
  });
}

document.querySelectorAll('[data-drawer]').forEach((opener) => {
  const drawer = document.getElementById(opener.dataset.drawer);
  const code = drawer.querySelector('[data-sql]');
  const copy = drawer.querySelector('[data-copy]');
  const feedback = drawer.querySelector('[role="status"]');

  opener.hidden = false;
  opener.addEventListener('click', () => {
    feedback.textContent = '';
    drawer.showModal();
  });
  drawer.addEventListener('close', () => opener.focus());
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      feedback.textContent = 'SQL copied.';
    } catch {
      feedback.textContent = 'Clipboard unavailable. Select the SQL to copy it.';
    }
  });
});

const railToggle = document.querySelector('[data-rail-toggle]');
if (railToggle) {
  const shell = document.querySelector('.tv-shell');
  function setRail(expanded) {
    shell.classList.toggle('rail-expanded', expanded);
    railToggle.setAttribute('aria-expanded', expanded);
    railToggle.setAttribute('aria-label', expanded ? 'Collapse navigation labels' : 'Expand navigation labels');
  }
  railToggle.hidden = false;
  try { setRail(localStorage.getItem('threatvault.rail') === 'expanded'); } catch {}
  railToggle.addEventListener('click', () => {
    const expanded = !shell.classList.contains('rail-expanded');
    setRail(expanded);
    try { localStorage.setItem('threatvault.rail', expanded ? 'expanded' : 'collapsed'); } catch {}
  });
}
document.querySelectorAll('[data-dialog-open]').forEach(button => {
  const dialog = document.getElementById(button.dataset.dialogOpen);
  if (!dialog) return;
  button.addEventListener('click', () => dialog.showModal());
  dialog.addEventListener('close', () => button.focus());
});

const upload = document.querySelector('[data-csv-upload]');
if (upload) upload.addEventListener('submit', async event => {
  event.preventDefault();
  const button = upload.querySelector('button');
  const status = upload.querySelector('[role="status"]');
  button.disabled = true;
  status.textContent = 'Validating CSV…';
  try {
    const response = await fetch(upload.action + '?' + new URLSearchParams({ site: upload.elements.site.value }), {
      method: 'POST', headers: { 'Content-Type': 'text/csv', 'X-CSRF-Token': upload.elements._csrf.value },
      body: upload.elements.csv.files[0],
    });
    if (response.status === 413) throw new Error('Upload a CSV file up to 12 MiB.');
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Validation failed.');
    location.assign(result.next);
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
  }
});
document.querySelectorAll('[data-operation-form]').forEach(form => {
  form.addEventListener('submit', () => {
    const button = form.querySelector('button');
    button.disabled = true;
    button.textContent = 'Running…';
  });
});

const chartReadout = document.querySelector('[data-chart-readout]');
if (chartReadout) {
  document.querySelectorAll('[data-event-point]').forEach(point => {
    const inspect = () => { chartReadout.textContent = point.dataset.eventPoint; };
    point.addEventListener('pointerenter', inspect);
    point.addEventListener('focus', inspect);
    point.addEventListener('click', inspect);
  });
}
