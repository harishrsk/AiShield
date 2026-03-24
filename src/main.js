/**
 * ShieldAI — Main Application Entry
 * Orchestrates views: Dashboard → API Setup → Scan Progress → Results
 */
import { renderHeader, updateHeaderStatus } from './components/header.js';
import { renderDashboard } from './components/dashboard.js';
import { renderScanProgress, updateModuleStatus, addTickerFinding, resetProgressState } from './components/scan-progress.js';
import { renderResults } from './components/results.js';
import { showFixModal } from './components/fix-modal.js';
import { renderApiSetup } from './components/api-setup.js';
import { runFullScan } from './scanner/index.js';
import { recordFix } from './scanner/ai-engine.js';
import { hasApiKey, analyzeWithGemini } from './scanner/gemini.js';

// App state
const state = {
  view: 'dashboard',
  lastResults: null,
  lastScore: null,
  lastScanTime: null,
  fixedIssues: new Set()
};

const content = document.getElementById('app-content');

// --- Initialize ---
function init() {
  renderHeader();
  showDashboard();
}

// --- Views ---
function showDashboard() {
  state.view = 'dashboard';
  updateHeaderStatus(state.lastScore != null ? `Score: ${state.lastScore}` : 'Protected');
  renderDashboard(content, {
    lastScore: state.lastScore,
    lastScanTime: state.lastScanTime,
    onStartScan: startScan,
    onSettings: showApiSetup,
    geminiActive: hasApiKey()
  });
}

function showApiSetup() {
  state.view = 'api-setup';
  updateHeaderStatus('Settings');
  renderApiSetup(content, {
    onComplete: () => showDashboard(),
    onSkip: () => showDashboard()
  });
}

async function startScan() {
  state.view = 'scanning';
  resetProgressState();
  updateHeaderStatus('Scanning...', true);
  renderScanProgress(content);

  try {
    const results = await runFullScan(
      (moduleId, status, findings) => {
        updateModuleStatus(moduleId, status, findings);
      },
      (finding) => {
        addTickerFinding(finding);
      }
    );

    // If Gemini is configured, run LLM analysis
    if (hasApiKey()) {
      updateModuleStatus('ai-analysis', 'scanning', null);
      const moduleStatus = document.getElementById('scan-module-status-ai-analysis');
      if (moduleStatus) moduleStatus.textContent = 'Consulting Gemini AI...';

      const geminiInsights = await analyzeWithGemini(
        results.findings,
        results.context,
        results
      );

      if (geminiInsights) {
        results.geminiAnalysis = geminiInsights;

        // Merge Gemini insights into findings
        if (geminiInsights.findingInsights) {
          for (const finding of results.findings) {
            const geminiInsight = geminiInsights.findingInsights[finding.id];
            if (geminiInsight) {
              finding.insight = '✨ ' + geminiInsight;
              finding.geminiEnhanced = true;
            }
          }
        }
      }

      updateModuleStatus('ai-analysis', 'complete', null);
    }

    state.lastResults = results;
    state.lastScore = results.overallScore;
    state.lastScanTime = results.scanTime;

    await new Promise(r => setTimeout(r, 800));
    showResults();
  } catch (err) {
    console.error('Scan failed:', err);
    updateHeaderStatus('Scan Error', true);
    content.innerHTML = `
      <div class="empty-state">
        <div class="empty-state__icon">❌</div>
        <h2 class="empty-state__title">Scan Failed</h2>
        <p class="empty-state__text">An error occurred during scanning. Please try again.</p>
        <button class="btn btn--primary" id="btn-retry" style="margin-top: var(--space-lg);">Retry Scan</button>
      </div>
    `;
    document.getElementById('btn-retry')?.addEventListener('click', showDashboard);
  }
}

function showResults() {
  state.view = 'results';
  const score = state.lastResults.overallScore;
  const hasIssues = state.lastResults.threatSummary.critical > 0 || state.lastResults.threatSummary.warning > 0;
  updateHeaderStatus(`Score: ${score}`, hasIssues);

  renderResults(content, {
    results: state.lastResults,
    fixedIssues: state.fixedIssues,
    onFixClick: (finding) => {
      showFixModal(finding, {
        onAccept: (f) => {
          state.fixedIssues.add(f.id);
          recordFix(f.id);
          showResults();
        },
        onDismiss: () => {}
      });
    },
    onRescan: startScan
  });
}

// --- Boot ---
init();
