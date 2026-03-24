/**
 * Scan Progress Component
 * Shows live scan progress with module status and findings ticker
 */
import { getScanModules } from '../scanner/index.js';

export function renderScanProgress(container) {
  const modules = getScanModules();

  container.innerHTML = `
    <div class="scan-progress">
      <div class="scan-progress__header">
        <h1 class="scan-progress__title">Scanning Your Device</h1>
        <p class="scan-progress__subtitle">AI is analyzing your security in real-time</p>
      </div>

      <!-- Orbit Visual -->
      <div class="scan-progress__visual">
        <div class="scan-progress__orbit-ring"></div>
        <div class="scan-progress__orbit-dot"></div>
        <div class="scan-progress__center-icon">🛡️</div>
      </div>

      <!-- Progress Bar -->
      <div class="scan-progress-bar">
        <div class="scan-progress-bar__track">
          <div class="scan-progress-bar__fill" id="scan-progress-fill" style="width: 0%"></div>
        </div>
        <div class="scan-progress-bar__label">
          <span id="scan-progress-module">Initializing...</span>
          <span id="scan-progress-percent">0%</span>
        </div>
      </div>

      <!-- Module List -->
      <div class="scan-progress__modules" id="scan-modules-list">
        ${modules.map(m => `
          <div class="scan-module" id="scan-module-${m.id}" data-module="${m.id}">
            <div class="scan-module__icon">${m.icon}</div>
            <div class="scan-module__info">
              <div class="scan-module__name">${m.name}</div>
              <div class="scan-module__status" id="scan-module-status-${m.id}">Pending...</div>
            </div>
            <div class="scan-module__indicator" id="scan-module-indicator-${m.id}"></div>
          </div>
        `).join('')}
        <div class="scan-module" id="scan-module-ai-analysis" data-module="ai-analysis">
          <div class="scan-module__icon">🤖</div>
          <div class="scan-module__info">
            <div class="scan-module__name">AI Analysis</div>
            <div class="scan-module__status" id="scan-module-status-ai-analysis">Pending...</div>
          </div>
          <div class="scan-module__indicator" id="scan-module-indicator-ai-analysis"></div>
        </div>
      </div>

      <!-- Live Findings -->
      <div class="findings-ticker" id="findings-ticker" style="display: none;">
        <div class="findings-ticker__title">Live Findings</div>
        <div id="findings-ticker-list"></div>
      </div>
    </div>
  `;
}

const totalModules = getScanModules().length + 1; // +1 for AI analysis
let completedModules = 0;

export function updateModuleStatus(moduleId, status, findings) {
  const moduleEl = document.getElementById(`scan-module-${moduleId}`);
  const statusEl = document.getElementById(`scan-module-status-${moduleId}`);
  const indicatorEl = document.getElementById(`scan-module-indicator-${moduleId}`);

  if (!moduleEl) return;

  // Remove previous states
  moduleEl.classList.remove('is-active', 'is-complete', 'is-issue');

  if (status === 'scanning') {
    moduleEl.classList.add('is-active');
    statusEl.textContent = 'Scanning...';
    indicatorEl.innerHTML = '<div class="scan-module__spinner"></div>';

    // Update progress bar label
    const label = document.getElementById('scan-progress-module');
    if (label) {
      const name = moduleEl.querySelector('.scan-module__name')?.textContent || moduleId;
      label.textContent = `Analyzing ${name}...`;
    }
  } else if (status === 'complete') {
    completedModules++;
    const hasIssues = findings && findings.some(f => f.severity === 'critical' || f.severity === 'warning');
    moduleEl.classList.add(hasIssues ? 'is-issue' : 'is-complete');
    const issueCount = findings ? findings.filter(f => f.severity !== 'safe' && f.severity !== 'info').length : 0;
    statusEl.textContent = hasIssues ? `${issueCount} issue(s) found` : 'Secure ✓';
    indicatorEl.innerHTML = hasIssues
      ? `<span style="color: var(--status-warning); font-size: 16px;">⚠️</span>`
      : `<span class="scan-module__check">✓</span>`;

    // Update progress bar
    const percent = Math.round((completedModules / totalModules) * 100);
    const fill = document.getElementById('scan-progress-fill');
    const percentEl = document.getElementById('scan-progress-percent');
    if (fill) fill.style.width = `${percent}%`;
    if (percentEl) percentEl.textContent = `${percent}%`;
  } else if (status === 'error') {
    completedModules++;
    statusEl.textContent = 'Error';
    indicatorEl.innerHTML = '<span style="color: var(--text-muted);">—</span>';
  }
}

export function addTickerFinding(finding) {
  const ticker = document.getElementById('findings-ticker');
  const list = document.getElementById('findings-ticker-list');
  if (!ticker || !list) return;

  ticker.style.display = 'block';

  const severityColors = {
    critical: 'var(--status-critical)',
    warning: 'var(--status-warning)',
    safe: 'var(--status-safe)',
    info: 'var(--status-info)'
  };

  const item = document.createElement('div');
  item.className = 'findings-ticker__item';
  item.innerHTML = `
    <div class="findings-ticker__item-dot" style="background: ${severityColors[finding.severity] || 'var(--text-muted)'}"></div>
    <span>${finding.title}</span>
  `;

  list.insertBefore(item, list.firstChild);

  // Keep only last 10
  while (list.children.length > 10) {
    list.removeChild(list.lastChild);
  }

  // Auto scroll
  ticker.scrollTop = 0;
}

export function resetProgressState() {
  completedModules = 0;
}
