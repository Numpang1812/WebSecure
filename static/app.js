const form = document.querySelector('#scan-form');
const statusBox = document.querySelector('#scan-status');
const results = document.querySelector('#results');
const findings = document.querySelector('#findings');
let latestResult = null;
const scanButton = form.querySelector('button');

async function checkScanner() {
  try {
    const response = await fetch('./api/status', { cache: 'no-store' });
    if (!response.ok) throw new Error('Unavailable');
    const status = await response.json();
    if (status.scanner !== 'available') throw new Error('Unavailable');
    document.querySelector('#workspace-label').textContent = status.mode === 'hosted' ? 'ONLINE WORKSPACE' : 'LOCAL WORKSPACE';
    document.querySelector('#scanner-note').textContent = status.mode === 'hosted' ? 'Checks run on the WebSecure server.' : 'Checks run from your local device.';
    scanButton.disabled = false;
    scanButton.querySelector('span').textContent = 'Start website scan';
  } catch {
    document.querySelector('#workspace-label').textContent = 'FRONTEND PREVIEW';
    document.querySelector('#scanner-note').textContent = 'Website scans need the Python app. Run WebSecure locally to use the scanner.';
    scanButton.querySelector('span').textContent = 'Scanner unavailable here';
  }
}

checkScanner();

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function showResult(data) {
  latestResult = data;
  const summary = data.summary || {};
  const items = summary.findings || [];
  document.querySelector('#result-target').textContent = data.target;
  const overview = document.querySelector('#result-summary');
  overview.replaceChildren();
  for (const [label, value] of [['Security score', `${summary.security_score ?? '—'} / 100`], ['Grade', summary.grade ?? '—'], ['Risk level', summary.risk_level ?? 'Unknown'], ['Findings', String(items.length)]]) {
    const box = element('div', 'metric');
    box.append(element('span', '', label), element('strong', '', String(value)));
    overview.append(box);
  }
  const incomplete = !data.ssl?.available || !data.web?.available;
  document.querySelector('#result-message').textContent = incomplete
    ? 'Some checks could not be completed. Review the findings before relying on this score.'
    : 'This is a basic security check, not a guarantee that the website is safe.';
  findings.replaceChildren();
  if (!items.length) findings.append(element('p', 'empty-findings', 'No issues were reported in this basic scan.'));
  for (const item of items) {
    const row = element('article', 'finding');
    const head = element('div', 'finding-heading');
    const severity = ['high', 'medium', 'low', 'info'].includes(String(item.severity).toLowerCase()) ? String(item.severity).toLowerCase() : 'info';
    head.append(element('span', `severity ${severity}`, item.severity || 'Info'), element('span', 'finding-category', item.category || 'Website'));
    row.append(head, element('h4', '', item.issue || 'Finding'), element('p', '', item.fix || 'Review this finding with your website team.'));
    findings.append(row);
  }
  results.hidden = false;
  results.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = form.querySelector('button');
  button.disabled = true;
  button.querySelector('span').textContent = 'Scanning your website…';
  statusBox.hidden = false;
  statusBox.className = 'scan-status';
  statusBox.textContent = 'Your scan is running. This can take a few minutes, so feel free to stay on this page.';
  results.hidden = true;
  try {
    const response = await fetch('./api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target: document.querySelector('#website').value.trim(), authorized: document.querySelector('#authorized').checked }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Something went wrong. Please try again.');
    statusBox.hidden = true;
    showResult(data);
  } catch (error) {
    statusBox.className = 'scan-status error';
    statusBox.textContent = error.message || 'Could not connect to WebSecure. Please make sure the local app is running.';
  } finally {
    button.disabled = false;
    button.querySelector('span').textContent = 'Start website scan';
  }
});

document.querySelector('#download').addEventListener('click', () => {
  if (!latestResult) return;
  const blob = new Blob([JSON.stringify(latestResult, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'websecure-report.json';
  link.click();
  URL.revokeObjectURL(url);
});
