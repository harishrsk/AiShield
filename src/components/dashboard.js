/**
 * Dashboard Component
 * Main view with security score ring and scan button
 */
import { getScoreGrade } from '../scanner/ai-engine.js';

export function renderDashboard(container, { lastScore, lastScanTime, onStartScan, onSettings, geminiActive }) {
  const score = lastScore ?? null;
  const grade = score !== null ? getScoreGrade(score) : null;

  const circumference = 2 * Math.PI * 88;
  const dashOffset = score !== null ? circumference * (1 - score / 100) : circumference;

  const scoreColor = grade?.color || 'var(--accent-cyan)';

  container.innerHTML = `
    <div class="dashboard animate-fade-in">
      <!-- Score Ring -->
      <div class="score-ring-container">
        <div class="score-ring">
          <svg class="score-ring__svg" viewBox="0 0 200 200">
            <defs>
              <linearGradient id="scoreGradient" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="${score !== null && score < 50 ? 'var(--status-critical)' : 'var(--accent-indigo)'}" />
                <stop offset="50%" stop-color="${score !== null && score < 70 ? 'var(--status-warning)' : 'var(--accent-cyan)'}" />
                <stop offset="100%" stop-color="${score !== null ? (score >= 70 ? 'var(--status-safe)' : 'var(--status-warning)') : 'var(--accent-cyan)'}" />
              </linearGradient>
            </defs>
            <circle class="score-ring__bg" cx="100" cy="100" r="88" />
            <circle
              class="score-ring__progress"
              cx="100" cy="100" r="88"
              stroke-dasharray="${circumference}"
              stroke-dashoffset="${dashOffset}"
            />
          </svg>
          <div class="score-ring__value">
            ${score !== null ? `
              <div class="score-ring__number" style="color: ${scoreColor}">${score}</div>
              <div class="score-ring__label">${grade.grade}</div>
            ` : `
              <div class="score-ring__number" style="color: var(--text-muted); font-size: var(--font-2xl);">—</div>
              <div class="score-ring__label">Not Scanned</div>
            `}
          </div>
        </div>

        ${score !== null ? `
          <p style="color: var(--text-secondary); font-size: var(--font-sm); margin-top: var(--space-md); text-align: center;">
            ${grade.label}
          </p>
        ` : `
          <p style="color: var(--text-muted); font-size: var(--font-sm); margin-top: var(--space-md); text-align: center;">
            Tap below to run a live AI security scan
          </p>
        `}
      </div>

      <!-- Scan Button -->
      <div class="scan-button-wrap">
        <div class="scan-button is-idle">
          <div class="scan-button__pulse"></div>
          <button id="btn-start-scan" class="btn btn--primary btn--lg btn--full" style="position:relative; z-index:1;">
            <span>🔍</span>
            <span>${score !== null ? 'Scan Again' : 'Start AI Scan'}</span>
          </button>
        </div>
      </div>

      ${lastScanTime ? `
        <p style="text-align: center; color: var(--text-muted); font-size: var(--font-xs); margin-top: var(--space-sm);">
          Last scan: ${new Date(lastScanTime).toLocaleString()}
        </p>
      ` : ''}

      <!-- Gemini Status -->
      <div style="margin-top: var(--space-lg);">
        <button id="btn-gemini-settings" class="glass-card" style="width: 100%; padding: var(--space-md) var(--space-lg); cursor: pointer; border: 1px solid ${geminiActive ? 'rgba(52,211,153,0.3)' : 'rgba(255,191,0,0.3)'}; text-align: left;">
          <div style="display: flex; align-items: center; gap: var(--space-md);">
            <span style="font-size: 24px;">${geminiActive ? '✨' : '🔑'}</span>
            <div style="flex: 1;">
              <div class="font-semibold" style="font-size: var(--font-sm);">${geminiActive ? 'Gemini AI Active' : 'Connect Gemini AI'}</div>
              <div class="text-muted" style="font-size: var(--font-xs);">${geminiActive ? 'LLM-powered analysis enabled' : 'Tap to set up free API key for smarter scans'}</div>
            </div>
            <span style="color: var(--text-muted); font-size: 18px;">⚙️</span>
          </div>
        </button>
      </div>

      <!-- Feature Cards -->
      <div class="stagger-children" style="margin-top: var(--space-2xl); display: flex; flex-direction: column; gap: var(--space-sm);">
        <div class="glass-card" style="padding: var(--space-md) var(--space-lg);">
          <div style="display: flex; align-items: center; gap: var(--space-md);">
            <span style="font-size: 24px;">🤖</span>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">AI-Powered Analysis</div>
              <div class="text-muted" style="font-size: var(--font-xs);">Context-aware threat detection & scoring</div>
            </div>
          </div>
        </div>
        <div class="glass-card" style="padding: var(--space-md) var(--space-lg);">
          <div style="display: flex; align-items: center; gap: var(--space-md);">
            <span style="font-size: 24px;">⚡</span>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Live Scanning</div>
              <div class="text-muted" style="font-size: var(--font-xs);">Real-time device & browser probing</div>
            </div>
          </div>
        </div>
        <div class="glass-card" style="padding: var(--space-md) var(--space-lg);">
          <div style="display: flex; align-items: center; gap: var(--space-md);">
            <span style="font-size: 24px;">🔧</span>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Smart Fixes</div>
              <div class="text-muted" style="font-size: var(--font-xs);">Accept AI-proposed fixes with one tap</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  document.getElementById('btn-start-scan')?.addEventListener('click', onStartScan);
  document.getElementById('btn-gemini-settings')?.addEventListener('click', onSettings);
}
