/**
 * API Key Setup Component
 * Guided flow for obtaining and entering a free Gemini API key
 */
import { saveApiKey, validateApiKey, getApiKey, clearApiKey, hasApiKey } from '../scanner/gemini.js';

export function renderApiSetup(container, { onComplete, onSkip }) {
  const existingKey = getApiKey();
  const masked = existingKey ? existingKey.slice(0, 6) + '••••••••' + existingKey.slice(-4) : '';

  container.innerHTML = `
    <div class="animate-fade-in" style="max-width: 480px; margin: 0 auto;">
      <!-- Header -->
      <div style="text-align: center; margin-bottom: var(--space-xl);">
        <div style="font-size: 48px; margin-bottom: var(--space-md);">🔑</div>
        <h1 style="font-size: var(--font-2xl); font-weight: 800; margin-bottom: var(--space-xs);">
          Connect <span class="text-gradient">Gemini AI</span>
        </h1>
        <p style="color: var(--text-muted); font-size: var(--font-sm);">
          Supercharge your scans with Google's AI for truly intelligent analysis
        </p>
      </div>

      ${existingKey ? `
        <!-- Existing Key -->
        <div class="glass-card" style="margin-bottom: var(--space-lg); border-left: 3px solid var(--status-safe);">
          <div style="display: flex; align-items: center; gap: var(--space-sm); margin-bottom: var(--space-sm);">
            <span style="color: var(--status-safe);">✓</span>
            <span class="font-semibold" style="font-size: var(--font-sm);">API Key Configured</span>
          </div>
          <div style="font-size: var(--font-xs); color: var(--text-muted); font-family: monospace;">${masked}</div>
          <div style="display: flex; gap: var(--space-sm); margin-top: var(--space-md);">
            <button id="btn-update-key" class="btn btn--ghost btn--sm" style="flex: 1;">Change Key</button>
            <button id="btn-remove-key" class="btn btn--ghost btn--sm" style="flex: 1; color: var(--status-critical);">Remove</button>
          </div>
        </div>
      ` : ''}

      <!-- Step-by-step Guide -->
      <div class="glass-card glass-card--elevated" style="margin-bottom: var(--space-lg);">
        <div style="font-size: var(--font-xs); font-weight: 600; color: var(--accent-cyan); text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: var(--space-md);">
          Get Your Free API Key (2 minutes)
        </div>

        <div style="display: flex; flex-direction: column; gap: var(--space-md);">
          <!-- Step 1 -->
          <div style="display: flex; gap: var(--space-md);">
            <div style="width: 28px; height: 28px; border-radius: 50%; background: var(--gradient-primary); display: flex; align-items: center; justify-content: center; font-size: var(--font-xs); font-weight: 700; flex-shrink: 0; color: white;">1</div>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Open Google AI Studio</div>
              <p style="font-size: var(--font-xs); color: var(--text-muted); margin-top: 2px;">
                Click the link below to go to Google's AI Studio
              </p>
              <a href="https://aistudio.google.com/apikey" target="_blank" rel="noopener"
                 id="link-ai-studio"
                 style="display: inline-flex; align-items: center; gap: 6px; margin-top: var(--space-sm); padding: 8px 16px; background: rgba(66,133,244,0.1); border: 1px solid rgba(66,133,244,0.3); border-radius: var(--radius-sm); color: #4285f4; font-size: var(--font-xs); font-weight: 600; text-decoration: none; transition: all var(--transition-fast);">
                🌐 aistudio.google.com/apikey
                <span style="font-size: 10px;">↗</span>
              </a>
            </div>
          </div>

          <!-- Step 2 -->
          <div style="display: flex; gap: var(--space-md);">
            <div style="width: 28px; height: 28px; border-radius: 50%; background: var(--gradient-primary); display: flex; align-items: center; justify-content: center; font-size: var(--font-xs); font-weight: 700; flex-shrink: 0; color: white;">2</div>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Sign in with Google</div>
              <p style="font-size: var(--font-xs); color: var(--text-muted); margin-top: 2px;">
                Use any Google account. No credit card required.
              </p>
            </div>
          </div>

          <!-- Step 3 -->
          <div style="display: flex; gap: var(--space-md);">
            <div style="width: 28px; height: 28px; border-radius: 50%; background: var(--gradient-primary); display: flex; align-items: center; justify-content: center; font-size: var(--font-xs); font-weight: 700; flex-shrink: 0; color: white;">3</div>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Click "Create API Key"</div>
              <p style="font-size: var(--font-xs); color: var(--text-muted); margin-top: 2px;">
                Select "Create API key in new project" — it's instant and free.
              </p>
            </div>
          </div>

          <!-- Step 4 -->
          <div style="display: flex; gap: var(--space-md);">
            <div style="width: 28px; height: 28px; border-radius: 50%; background: var(--gradient-primary); display: flex; align-items: center; justify-content: center; font-size: var(--font-xs); font-weight: 700; flex-shrink: 0; color: white;">4</div>
            <div>
              <div class="font-semibold" style="font-size: var(--font-sm);">Copy & Paste Below</div>
              <p style="font-size: var(--font-xs); color: var(--text-muted); margin-top: 2px;">
                Copy the API key and paste it in the field below.
              </p>
            </div>
          </div>
        </div>
      </div>

      <!-- Free Tier Info -->
      <div class="glass-card" style="margin-bottom: var(--space-lg); padding: var(--space-md); border-left: 3px solid var(--status-safe);">
        <div style="display: flex; align-items: center; gap: var(--space-sm); margin-bottom: var(--space-xs);">
          <span style="font-size: 14px;">💰</span>
          <span class="font-semibold" style="font-size: var(--font-sm); color: var(--status-safe);">100% Free</span>
        </div>
        <p style="font-size: var(--font-xs); color: var(--text-muted); line-height: 1.6;">
          Gemini's free tier includes <strong style="color: var(--text-secondary);">15 requests/minute</strong> and
          <strong style="color: var(--text-secondary);">1,500 requests/day</strong> — enough for hundreds of scans daily.
          No credit card. No billing.
        </p>
      </div>

      <!-- API Key Input -->
      <div style="margin-bottom: var(--space-lg);">
        <label style="font-size: var(--font-xs); font-weight: 600; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.06em; display: block; margin-bottom: var(--space-sm);">
          Your Gemini API Key
        </label>
        <div style="position: relative;">
          <input
            type="password"
            id="input-api-key"
            placeholder="AIzaSy..."
            value="${existingKey || ''}"
            autocomplete="off"
            style="
              width: 100%;
              padding: 14px 16px;
              padding-right: 44px;
              background: var(--bg-tertiary);
              border: 1px solid var(--glass-border);
              border-radius: var(--radius-md);
              color: var(--text-primary);
              font-family: monospace;
              font-size: var(--font-sm);
              outline: none;
              transition: border-color var(--transition-fast);
              box-sizing: border-box;
            "
          />
          <button id="btn-toggle-key" style="
            position: absolute; right: 8px; top: 50%; transform: translateY(-50%);
            background: none; border: none; cursor: pointer; font-size: 18px; padding: 4px;
            color: var(--text-muted);
          " title="Show/hide key">👁️</button>
        </div>
        <div id="key-validation-msg" style="font-size: var(--font-xs); margin-top: var(--space-sm); min-height: 20px;"></div>
      </div>

      <!-- Actions -->
      <div style="display: flex; flex-direction: column; gap: var(--space-sm);">
        <button id="btn-save-key" class="btn btn--primary btn--full btn--lg">
          <span>✨</span> Activate Gemini AI
        </button>
        <button id="btn-skip" class="btn btn--ghost btn--full">
          Skip — Use built-in AI only
        </button>
      </div>

      <!-- Privacy Note -->
      <div style="text-align: center; margin-top: var(--space-xl); padding: var(--space-md);">
        <p style="font-size: 11px; color: var(--text-muted); line-height: 1.6;">
          🔒 Your API key is stored locally in your browser only.<br>
          Scan data is sent directly to Google's API — ShieldAI has no server.
        </p>
      </div>
    </div>
  `;

  // --- Event Bindings ---

  // Toggle key visibility
  const input = document.getElementById('input-api-key');
  document.getElementById('btn-toggle-key')?.addEventListener('click', () => {
    input.type = input.type === 'password' ? 'text' : 'password';
  });

  // Focus styling
  input?.addEventListener('focus', () => { input.style.borderColor = 'var(--accent-cyan)'; });
  input?.addEventListener('blur', () => { input.style.borderColor = 'var(--glass-border)'; });

  // Save & validate
  document.getElementById('btn-save-key')?.addEventListener('click', async () => {
    const key = input.value.trim();
    const msgEl = document.getElementById('key-validation-msg');
    const btn = document.getElementById('btn-save-key');

    if (!key) {
      msgEl.innerHTML = '<span style="color: var(--status-warning);">⚠️ Please enter your API key</span>';
      return;
    }

    if (!key.startsWith('AIza')) {
      msgEl.innerHTML = '<span style="color: var(--status-warning);">⚠️ Gemini API keys typically start with "AIza"</span>';
      return;
    }

    // Validate
    btn.disabled = true;
    btn.innerHTML = '<span class="scan-module__spinner" style="width:18px;height:18px;border-top-color:white;"></span> Validating...';
    msgEl.innerHTML = '<span style="color: var(--text-muted);">Checking API key...</span>';

    const result = await validateApiKey(key);

    if (result.valid) {
      saveApiKey(key);
      msgEl.innerHTML = '<span style="color: var(--status-safe);">✅ API key is valid! Gemini AI activated.</span>';
      btn.innerHTML = '✅ Connected!';
      btn.style.background = 'var(--gradient-success)';

      setTimeout(() => onComplete(), 1200);
    } else {
      btn.disabled = false;
      btn.innerHTML = '<span>✨</span> Activate Gemini AI';
      msgEl.innerHTML = `<span style="color: var(--status-critical);">❌ Invalid key: ${result.error}</span>`;
    }
  });

  // Skip
  document.getElementById('btn-skip')?.addEventListener('click', onSkip);

  // Remove key
  document.getElementById('btn-remove-key')?.addEventListener('click', () => {
    clearApiKey();
    renderApiSetup(container, { onComplete, onSkip });
  });

  // Update key
  document.getElementById('btn-update-key')?.addEventListener('click', () => {
    clearApiKey();
    renderApiSetup(container, { onComplete, onSkip });
  });
}
