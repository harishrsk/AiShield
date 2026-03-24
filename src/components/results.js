/**
 * Results Component — Two-Panel Layout
 * LEFT: Technical results (AI metrics, Bayesian, attack chains, issue cards)
 * RIGHT: User-friendly explanations (plain language, location, humor)
 */
import { getScoreGrade } from '../scanner/ai-engine.js';
import { generateAllExplanations } from '../scanner/friendly-explainer.js';

export function renderResults(container, { results, onFixClick, onRescan, fixedIssues }) {
  const { findings, overallScore, threatSummary, attackChains, threatPosteriors, trend, aiMetrics, geminiAnalysis } = results;
  const grade = getScoreGrade(overallScore);

  const circumference = 2 * Math.PI * 88;
  const dashOffset = circumference * (1 - overallScore / 100);

  const critical = findings.filter(f => f.severity === 'critical');
  const warnings = findings.filter(f => f.severity === 'warning');
  const infos = findings.filter(f => f.severity === 'info');
  const safe = findings.filter(f => f.severity === 'safe');

  // Top 3 Bayesian threats
  const topThreats = threatPosteriors
    ? Object.entries(threatPosteriors)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .filter(([, prob]) => prob > 0.05)
    : [];

  // Generate user-friendly explanations
  const friendlyExplanations = generateAllExplanations(findings);

  container.innerHTML = `
    <div class="results animate-fade-in">
      <!-- Score Summary — Full Width -->
      <div class="score-ring-container">
        <div class="score-ring">
          <svg class="score-ring__svg" viewBox="0 0 200 200">
            <defs>
              <linearGradient id="scoreGradient" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="${overallScore < 50 ? 'var(--status-critical)' : 'var(--accent-indigo)'}" />
                <stop offset="100%" stop-color="${overallScore >= 70 ? 'var(--status-safe)' : 'var(--status-warning)'}" />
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
            <div class="score-ring__number results__summary-score" style="color: ${grade.color}">${overallScore}</div>
            <div class="score-ring__label">${grade.grade}</div>
          </div>
        </div>
        <p style="color: var(--text-secondary); font-size: var(--font-sm); margin-top: var(--space-md); text-align: center;">
          ${grade.label}
        </p>
      </div>

      <!-- Trend + Gemini — Full Width -->
      ${trend ? `
        <div class="glass-card" style="padding: var(--space-md); margin-bottom: var(--space-md); border-left: 3px solid ${trend.trend === 'improving' ? 'var(--status-safe)' : trend.trend === 'declining' ? 'var(--status-critical)' : 'var(--accent-cyan)'};">
          <div style="font-size: var(--font-sm); color: var(--text-secondary);">${trend.message}</div>
        </div>
      ` : ''}

      ${geminiAnalysis ? `
        <div class="glass-card glass-card--elevated" style="margin-bottom: var(--space-lg); border-left: 3px solid #4285f4;">
          <div style="display: flex; align-items: center; gap: var(--space-sm); margin-bottom: var(--space-md);">
            <span style="font-size: 18px;">✨</span>
            <span style="font-size: var(--font-xs); font-weight: 700; color: #4285f4; text-transform: uppercase; letter-spacing: 0.08em;">Gemini AI Analysis</span>
          </div>
          ${geminiAnalysis.overallAssessment ? `<p style="font-size: var(--font-sm); color: var(--text-secondary); line-height: 1.7; margin-bottom: var(--space-md);">${geminiAnalysis.overallAssessment}</p>` : ''}
          ${geminiAnalysis.criticalAction ? `
            <div style="background: rgba(239,68,68,0.08); border: 1px solid rgba(239,68,68,0.2); border-radius: var(--radius-sm); padding: var(--space-sm) var(--space-md); margin-bottom: var(--space-md);">
              <div style="font-size: var(--font-xs); font-weight: 600; color: var(--status-critical); margin-bottom: 4px;">🚨 Priority Action</div>
              <div style="font-size: var(--font-xs); color: var(--text-secondary); line-height: 1.5;">${geminiAnalysis.criticalAction}</div>
            </div>
          ` : ''}
          ${geminiAnalysis.personalizedTips?.length > 0 ? `
            <div style="margin-top: var(--space-sm);">
              <div style="font-size: var(--font-xs); font-weight: 600; color: var(--accent-cyan); margin-bottom: var(--space-sm);">💡 Personalized Tips</div>
              <ul style="list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px;">
                ${geminiAnalysis.personalizedTips.map(tip => `
                  <li style="font-size: var(--font-xs); color: var(--text-muted); line-height: 1.5; padding-left: 16px; position: relative;">
                    <span style="position: absolute; left: 0;">›</span>${tip}
                  </li>
                `).join('')}
              </ul>
            </div>
          ` : ''}
        </div>
      ` : ''}

      <!-- Stats — Full Width -->
      <div class="results__stats">
        <div class="results__stat">
          <div class="results__stat-number" style="color: var(--status-critical)">${threatSummary.critical}</div>
          <div class="results__stat-label">Critical</div>
        </div>
        <div class="results__stat">
          <div class="results__stat-number" style="color: var(--status-warning)">${threatSummary.warning}</div>
          <div class="results__stat-label">Warnings</div>
        </div>
        <div class="results__stat">
          <div class="results__stat-number" style="color: var(--status-safe)">${threatSummary.safe}</div>
          <div class="results__stat-label">Secure</div>
        </div>
      </div>

      <!-- ═══════════════════ TWO-PANEL SPLIT ═══════════════════ -->
      <div class="results-split">

        <!-- LEFT PANEL: Technical -->
        <div class="results-split__left">
          <div class="panel-header">
            <span class="panel-header__icon">⚙️</span>
            <span class="panel-header__title">Technical Analysis</span>
          </div>

          <!-- AI Engine Metrics -->
          ${aiMetrics ? `
            <div class="glass-card" style="padding: var(--space-md); margin-bottom: var(--space-md);">
              <div style="font-size: var(--font-xs); font-weight: 600; color: var(--accent-cyan); text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: var(--space-sm);">🤖 AI Engine Stats</div>
              <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: var(--space-xs); font-size: var(--font-xs); color: var(--text-muted);">
                <div>Neural: <span style="color: var(--text-primary); font-weight: 600;">${aiMetrics.neuralInferences}</span></div>
                <div>Bayesian: <span style="color: var(--text-primary); font-weight: 600;">${aiMetrics.bayesianThreats}</span></div>
                <div>Chains: <span style="color: var(--text-primary); font-weight: 600;">${aiMetrics.attackChainsDetected}</span></div>
                <div>NLG: <span style="color: var(--text-primary); font-weight: 600;">${aiMetrics.nlgInsightsGenerated}</span></div>
              </div>
            </div>
          ` : ''}

          <!-- Bayesian Threats -->
          ${topThreats.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">🧠 Bayesian Threats</div>
            <div class="glass-card" style="padding: var(--space-md); margin-bottom: var(--space-md);">
              ${topThreats.map(([threat, prob]) => {
                const pct = Math.round(prob * 100);
                const label = threat.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase());
                const color = pct > 20 ? 'var(--status-critical)' : pct > 10 ? 'var(--status-warning)' : 'var(--accent-cyan)';
                return `
                  <div style="margin-bottom: var(--space-xs);">
                    <div style="display: flex; justify-content: space-between; margin-bottom: 2px;">
                      <span style="font-size: 11px; color: var(--text-secondary);">${label}</span>
                      <span style="font-size: 11px; font-weight: 600; color: ${color};">${pct}%</span>
                    </div>
                    <div style="height: 3px; background: var(--bg-tertiary); border-radius: var(--radius-full); overflow: hidden;">
                      <div style="height: 100%; width: ${pct}%; background: ${color}; border-radius: var(--radius-full); transition: width 1s ease;"></div>
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          ` : ''}

          <!-- Attack Chains -->
          ${attackChains && attackChains.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">⛓️ Attack Chains</div>
            ${attackChains.map(chain => `
              <div class="glass-card" style="padding: var(--space-sm) var(--space-md); margin-bottom: var(--space-sm); border-left: 3px solid ${chain.severity === 'critical' ? 'var(--status-critical)' : 'var(--status-warning)'};">
                <div style="display: flex; align-items: center; gap: var(--space-xs); margin-bottom: 4px;">
                  <span style="font-size: 14px;">${chain.icon}</span>
                  <span style="font-size: var(--font-xs); font-weight: 600;">${chain.name}</span>
                  <span class="badge badge--${chain.severity}" style="margin-left: auto; font-size: 10px; padding: 1px 6px;">${Math.round(chain.completeness * 100)}%</span>
                </div>
                <p style="font-size: 11px; color: var(--text-muted); line-height: 1.4;">${chain.description}</p>
              </div>
            `).join('')}
          ` : ''}

          <!-- Technical Issue Cards -->
          ${critical.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">🔴 Critical (${critical.length})</div>
            <div class="stagger-children">${critical.map(f => renderTechCard(f, fixedIssues)).join('')}</div>
          ` : ''}
          ${warnings.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">🟡 Warnings (${warnings.length})</div>
            <div class="stagger-children">${warnings.map(f => renderTechCard(f, fixedIssues)).join('')}</div>
          ` : ''}
          ${infos.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">🔵 Info (${infos.length})</div>
            <div class="stagger-children">${infos.map(f => renderTechCard(f, fixedIssues)).join('')}</div>
          ` : ''}
          ${safe.length > 0 ? `
            <div class="results__section-title" style="font-size: var(--font-xs);">🟢 Secure (${safe.length})</div>
            <div class="stagger-children">${safe.map(f => renderTechCard(f, fixedIssues)).join('')}</div>
          ` : ''}
        </div>

        <!-- RIGHT PANEL: User-Friendly -->
        <div class="results-split__right">
          <div class="panel-header">
            <span class="panel-header__icon">😎</span>
            <span class="panel-header__title">What's Actually Going On</span>
          </div>

          ${friendlyExplanations.length === 0 ? `
            <div class="glass-card glass-card--elevated" style="padding: var(--space-xl); text-align: center;">
              <div style="font-size: 48px; margin-bottom: var(--space-md);">🎉</div>
              <div class="font-semibold" style="font-size: var(--font-md); margin-bottom: var(--space-xs);">All Clear!</div>
              <div style="font-size: var(--font-sm); color: var(--text-muted);">No issues found. Your device is tighter than Fort Knox. 🏰</div>
            </div>
          ` : ''}

          ${friendlyExplanations.map((exp, i) => `
            <div class="friendly-card animate-fade-in" style="animation-delay: ${i * 60}ms;">
              <!-- Header -->
              <div class="friendly-card__header">
                <div class="friendly-card__severity" style="background: ${exp.severity.color}20; color: ${exp.severity.color};">
                  ${exp.severity.emoji} ${exp.severity.label}
                </div>
                <div class="friendly-card__title">${exp.title}</div>
              </div>

              <!-- Location -->
              <div class="friendly-card__location">
                <span class="friendly-card__location-icon">${exp.location.icon}</span>
                <div>
                  <div class="friendly-card__location-name">${exp.location.location}</div>
                  <div class="friendly-card__location-detail">📍 ${exp.where}</div>
                </div>
              </div>

              <!-- Plain Language Explanation -->
              <div class="friendly-card__explanation">
                ${exp.simple}
              </div>

              <!-- Funny Text -->
              <div class="friendly-card__funny">
                ${exp.funny}
              </div>

              <!-- Severity vibe -->
              <div class="friendly-card__vibe">
                ${exp.severity.vibe}
              </div>
            </div>
          `).join('')}
        </div>
      </div>

      <!-- Actions — Full Width -->
      <div style="margin-top: var(--space-xl); display: flex; gap: var(--space-sm);">
        <button id="btn-rescan" class="btn btn--primary btn--full">
          <span>🔄</span> Scan Again
        </button>
      </div>
    </div>
  `;

  // Bind events
  document.getElementById('btn-rescan')?.addEventListener('click', onRescan);

  container.querySelectorAll('.issue-card[data-has-fix="true"]').forEach(card => {
    card.addEventListener('click', () => {
      const findingId = card.dataset.findingId;
      const finding = findings.find(f => f.id === findingId);
      if (finding) onFixClick(finding);
    });
  });
}

/**
 * Technical issue card — compact version for left panel
 */
function renderTechCard(finding, fixedIssues = new Set()) {
  const isFixed = fixedIssues.has(finding.id);
  const hasFix = finding.fix != null;

  const scoreInfo = finding.neuralScore != null
    ? `N:${finding.neuralScore} · KG:${finding.kgAmplification}x → ${finding.riskScore}`
    : (finding.riskScore > 0 ? `Risk: ${finding.riskScore}` : '');

  return `
    <div class="issue-card issue-card--compact ${isFixed ? 'is-fixed' : ''}"
         data-finding-id="${finding.id}"
         data-has-fix="${hasFix}"
         role="button"
         tabindex="0"
         id="issue-${finding.id}">
      <div class="issue-card__top">
        <div class="issue-card__severity-dot issue-card__severity-dot--${finding.severity}"></div>
        <div class="issue-card__content">
          <div class="issue-card__title">${isFixed ? '✅ ' : ''}${finding.title}</div>
          <div class="issue-card__module">${finding.module}${scoreInfo ? ` · ${scoreInfo}` : ''}</div>
        </div>
        ${hasFix && !isFixed ? '<div class="issue-card__arrow">→</div>' : ''}
      </div>
    </div>
  `;
}
