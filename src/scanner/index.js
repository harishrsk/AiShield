/**
 * Scanner Orchestrator
 * Runs all scan modules in sequence with progress callbacks,
 * feeds results to the AI engine
 */
import { scanNetwork } from './network.js';
import { scanBrowser } from './browser.js';
import { scanPermissions } from './permissions.js';
import { scanStorage } from './storage.js';
import { scanConnection } from './connection.js';
import { scanDevice } from './device.js';
import { analyzeFindings } from './ai-engine.js';

const SCAN_MODULES = [
  { id: 'network', name: 'Network Security', icon: '🌐', scanner: scanNetwork },
  { id: 'browser', name: 'Browser Security', icon: '🛡️', scanner: scanBrowser },
  { id: 'permissions', name: 'Permission Audit', icon: '🔐', scanner: scanPermissions },
  { id: 'storage', name: 'Storage Analysis', icon: '💾', scanner: scanStorage },
  { id: 'connection', name: 'Connection Security', icon: '🔗', scanner: scanConnection },
  { id: 'device', name: 'Device Security', icon: '📱', scanner: scanDevice }
];

export function getScanModules() {
  return SCAN_MODULES.map(m => ({ id: m.id, name: m.name, icon: m.icon }));
}

/**
 * Runs a full security scan with progress updates
 * @param {Function} onProgress - callback(moduleId, status, findings)
 *   status: 'scanning' | 'complete' | 'error'
 * @param {Function} onFinding - callback(finding) for live ticker
 * @returns {Promise<Object>} AI-analyzed results
 */
export async function runFullScan(onProgress, onFinding) {
  const allFindings = [];

  for (const mod of SCAN_MODULES) {
    onProgress(mod.id, 'scanning', null);

    try {
      // Slight delay for visual progression
      await delay(600 + Math.random() * 800);

      const findings = await mod.scanner();
      allFindings.push(...findings);

      // Emit individual findings for live ticker
      for (const f of findings) {
        onFinding(f);
        await delay(150);
      }

      onProgress(mod.id, 'complete', findings);
    } catch (err) {
      console.error(`Scanner ${mod.id} error:`, err);
      onProgress(mod.id, 'error', null);

      allFindings.push({
        id: `${mod.id}-error`,
        title: `${mod.name} Scan Error`,
        description: `Unable to complete ${mod.name.toLowerCase()} scan: ${err.message}`,
        severity: 'info',
        module: mod.name,
        fix: null
      });
    }
  }

  // AI Analysis phase
  onProgress('ai-analysis', 'scanning', null);
  await delay(1200);

  const results = analyzeFindings(allFindings);
  onProgress('ai-analysis', 'complete', null);

  return results;
}

function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}
