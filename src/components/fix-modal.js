/**
 * Fix Proposal Modal
 * Shows AI-generated fix details with Accept/Dismiss actions
 */

export function showFixModal(finding, { onAccept, onDismiss }) {
  const root = document.getElementById('modal-root');
  if (!root) return;

  const { fix } = finding;
  if (!fix) return;

  root.innerHTML = `
    <div class="modal-overlay" id="fix-modal-overlay">
      <div class="modal-content" id="fix-modal-content">
        <div class="modal-content__handle"></div>

        <div class="modal-content__header">
          <div class="modal-content__severity">
            <span class="badge badge--${finding.severity}">${finding.severity.toUpperCase()}</span>
            ${fix.autoApplicable ? '<span class="badge badge--info" style="margin-left: 6px;">AUTO-FIX</span>' : ''}
          </div>
          <h2 class="modal-content__title">${finding.title}</h2>
          <p class="modal-content__module">${finding.module} · Risk Score: ${finding.riskScore || 0}</p>
        </div>

        <div class="modal-content__body">
          <!-- Issue Description -->
          <div class="modal-content__section">
            <div class="modal-content__section-title">Issue Details</div>
            <p class="modal-content__description">${finding.description}</p>
            ${finding.insight ? `
              <div style="margin-top: var(--space-md); padding: var(--space-md); background: rgba(99,102,241,0.08); border-radius: var(--radius-sm); border-left: 3px solid var(--accent-indigo);">
                <div style="font-size: var(--font-xs); font-weight: 600; color: var(--accent-indigo); margin-bottom: 4px; text-transform: uppercase; letter-spacing: 0.05em;">AI Insight</div>
                <p style="font-size: var(--font-sm); color: var(--text-secondary); line-height: 1.6;">${finding.insight}</p>
              </div>
            ` : ''}
          </div>

          <!-- Proposed Fix -->
          <div class="modal-content__section">
            <div class="modal-content__section-title">🔧 Proposed Fix</div>
            <h3 style="font-size: var(--font-base); font-weight: 600; margin-bottom: var(--space-md);">${fix.title}</h3>
            <div class="modal-content__fix-box">
              ${fix.steps.map((step, i) => `
                <div class="modal-content__fix-step">
                  <div class="modal-content__fix-number">${i + 1}</div>
                  <div class="modal-content__fix-text">${step}</div>
                </div>
              `).join('')}
            </div>
          </div>

          ${fix.autoApplicable ? `
            <div style="padding: var(--space-md); background: var(--status-safe-bg); border-radius: var(--radius-sm); border: 1px solid rgba(16,185,129,0.2);">
              <div style="display: flex; align-items: center; gap: var(--space-sm); font-size: var(--font-sm);">
                <span>⚡</span>
                <span style="color: var(--status-safe); font-weight: 600;">Auto-fix available</span>
              </div>
              <p style="font-size: var(--font-xs); color: var(--text-secondary); margin-top: 4px;">
                ShieldAI can automatically apply this fix for you within the browser.
              </p>
            </div>
          ` : ''}
        </div>

        <div class="modal-content__actions">
          <button id="btn-dismiss-fix" class="btn btn--ghost">
            Dismiss
          </button>
          <button id="btn-accept-fix" class="btn btn--success">
            <span>✓</span> ${fix.autoApplicable ? 'Apply Fix' : 'Mark as Resolved'}
          </button>
        </div>
      </div>
    </div>
  `;

  // Prevent body scroll
  document.body.style.overflow = 'hidden';

  // Bind events
  const close = () => {
    const overlay = document.getElementById('fix-modal-overlay');
    if (overlay) {
      overlay.style.animation = 'none';
      overlay.style.opacity = '0';
      const content = document.getElementById('fix-modal-content');
      if (content) {
        content.style.transform = 'translateY(100%)';
        content.style.transition = 'transform 0.3s ease-in';
      }
      setTimeout(() => {
        root.innerHTML = '';
        document.body.style.overflow = '';
      }, 300);
    }
  };

  document.getElementById('btn-accept-fix').addEventListener('click', () => {
    // Auto-apply if applicable
    if (fix.autoApplicable && fix.autoAction) {
      performAutoFix(fix.autoAction);
    }
    close();
    onAccept(finding);
  });

  document.getElementById('btn-dismiss-fix').addEventListener('click', () => {
    close();
    onDismiss(finding);
  });

  // Close on overlay tap
  document.getElementById('fix-modal-overlay').addEventListener('click', (e) => {
    if (e.target.id === 'fix-modal-overlay') {
      close();
      onDismiss(finding);
    }
  });
}

/**
 * Performs auto-fix actions within the browser
 */
function performAutoFix(action) {
  switch (action) {
    case 'clear-cookies':
      // Clear cookies for current site
      document.cookie.split(';').forEach(c => {
        const name = c.trim().split('=')[0];
        document.cookie = `${name}=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/`;
      });
      break;

    case 'clear-sensitive-storage':
      // Clear only sensitive-looking keys
      const sensitivePatterns = [/token/i, /auth/i, /session/i, /password/i, /secret/i, /jwt/i, /bearer/i, /credential/i];
      for (let i = localStorage.length - 1; i >= 0; i--) {
        const key = localStorage.key(i);
        if (sensitivePatterns.some(p => p.test(key))) {
          localStorage.removeItem(key);
        }
      }
      break;

    case 'clear-localstorage':
      localStorage.clear();
      break;

    case 'unregister-sw':
      if ('serviceWorker' in navigator) {
        navigator.serviceWorker.getRegistrations().then(regs => {
          regs.forEach(r => r.unregister());
        });
      }
      break;

    case 'revoke-notifications':
      // Can't programmatically revoke, but we log it
      console.log('[ShieldAI] Notification revocation requires manual browser settings action.');
      break;

    default:
      console.log(`[ShieldAI] Auto-fix action "${action}" not implemented.`);
  }
}

export function hideFixModal() {
  const root = document.getElementById('modal-root');
  if (root) {
    root.innerHTML = '';
    document.body.style.overflow = '';
  }
}
