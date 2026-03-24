/**
 * App Header Component
 */
export function renderHeader() {
  const el = document.getElementById('app-header');
  el.innerHTML = `
    <header class="app-header">
      <div class="app-header__brand">
        <div class="app-header__logo">🛡️</div>
        <span class="app-header__title">Shield<span class="text-gradient">AI</span></span>
      </div>
      <div class="app-header__status">
        <span class="app-header__status-dot"></span>
        <span id="header-status-text">Protected</span>
      </div>
    </header>
  `;
}

export function updateHeaderStatus(text, isWarning = false) {
  const dot = document.querySelector('.app-header__status-dot');
  const textEl = document.getElementById('header-status-text');
  if (dot && textEl) {
    textEl.textContent = text;
    dot.style.background = isWarning ? 'var(--status-warning)' : 'var(--status-safe)';
    dot.style.setProperty('--glow-color', isWarning ? 'var(--status-warning-glow)' : 'var(--status-safe-glow)');
  }
}
