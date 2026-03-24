/**
 * Storage Security Analyzer
 * Examines localStorage, sessionStorage, and storage quota for security issues
 */
export async function scanStorage() {
  const findings = [];

  // 1. Analyze localStorage
  try {
    const lsLength = localStorage.length;
    let sensitiveKeys = [];
    let totalSize = 0;

    const sensitivePatterns = [
      /token/i, /auth/i, /session/i, /password/i, /secret/i,
      /key/i, /jwt/i, /bearer/i, /credential/i, /api.?key/i,
      /access/i, /refresh/i, /private/i, /cookie/i
    ];

    for (let i = 0; i < lsLength; i++) {
      const key = localStorage.key(i);
      const value = localStorage.getItem(key);
      totalSize += (key.length + (value?.length || 0)) * 2; // UTF-16

      for (const pattern of sensitivePatterns) {
        if (pattern.test(key)) {
          sensitiveKeys.push(key);
          break;
        }
      }
    }

    if (sensitiveKeys.length > 0) {
      findings.push({
        id: 'storage-sensitive-ls',
        title: `${sensitiveKeys.length} Potentially Sensitive Key(s) in Local Storage`,
        description: `Found storage keys that may contain sensitive data: ${sensitiveKeys.slice(0, 3).map(k => '"' + k + '"').join(', ')}${sensitiveKeys.length > 3 ? ` and ${sensitiveKeys.length - 3} more` : ''}. Local storage is accessible to any JavaScript on this page, including injected scripts.`,
        severity: 'critical',
        module: 'Storage',
        fix: {
          title: 'Secure Sensitive Storage',
          steps: [
            'Sensitive tokens and credentials should NOT be stored in localStorage',
            'Use HttpOnly cookies for authentication tokens instead',
            'Clear localStorage data for sites you no longer use',
            'Site developers should use secure, encrypted storage mechanisms'
          ],
          autoApplicable: true,
          autoAction: 'clear-sensitive-storage'
        }
      });
    }

    if (lsLength > 20) {
      findings.push({
        id: 'storage-excessive-ls',
        title: `${lsLength} Items in Local Storage`,
        description: `This site stores ${lsLength} items (${(totalSize / 1024).toFixed(1)} KB) in localStorage. Excessive storage can contain stale data, tracking identifiers, and cached credentials.`,
        severity: 'warning',
        module: 'Storage',
        fix: {
          title: 'Clean Up Local Storage',
          steps: [
            'Open DevTools → Application → Local Storage to review stored data',
            'Clear stale or unnecessary entries',
            'Consider clearing all site data if you don\'t need to stay logged in'
          ],
          autoApplicable: true,
          autoAction: 'clear-localstorage'
        }
      });
    }

    if (lsLength === 0) {
      findings.push({
        id: 'storage-ls-clean',
        title: 'Local Storage is Clean',
        description: 'No data stored in localStorage for this site.',
        severity: 'safe',
        module: 'Storage',
        fix: null
      });
    }
  } catch (e) {
    findings.push({
      id: 'storage-ls-blocked',
      title: 'Local Storage Access Blocked',
      description: 'Unable to access localStorage. This might indicate enhanced privacy settings, which is good for security.',
      severity: 'safe',
      module: 'Storage',
      fix: null
    });
  }

  // 2. Check sessionStorage
  try {
    const ssLength = sessionStorage.length;
    if (ssLength > 0) {
      let hasSensitive = false;
      for (let i = 0; i < ssLength; i++) {
        const key = sessionStorage.key(i);
        if (/token|auth|session|password|secret|jwt/i.test(key)) {
          hasSensitive = true;
          break;
        }
      }

      if (hasSensitive) {
        findings.push({
          id: 'storage-sensitive-ss',
          title: 'Sensitive Data in Session Storage',
          description: 'Session storage contains keys that may hold sensitive information. While session storage is cleared when the tab closes, it\'s still vulnerable to XSS attacks.',
          severity: 'warning',
          module: 'Storage',
          fix: {
            title: 'Review Session Storage',
            steps: [
              'Open DevTools → Application → Session Storage',
              'Review stored keys for any sensitive data',
              'Session tokens should use HttpOnly cookies instead of session storage'
            ],
            autoApplicable: false
          }
        });
      }
    }
  } catch (e) {}

  // 3. Storage quota
  if (navigator.storage && navigator.storage.estimate) {
    try {
      const estimate = await navigator.storage.estimate();
      const usedMB = (estimate.usage || 0) / (1024 * 1024);
      const quotaMB = (estimate.quota || 0) / (1024 * 1024);
      const usagePercent = quotaMB > 0 ? ((usedMB / quotaMB) * 100) : 0;

      if (usedMB > 50) {
        findings.push({
          id: 'storage-high-usage',
          title: `${usedMB.toFixed(1)} MB of Storage Used`,
          description: `This origin is using ${usedMB.toFixed(1)} MB out of ${quotaMB.toFixed(0)} MB (${usagePercent.toFixed(1)}%). Large storage usage may include cached malicious content, tracking databases, or bloated service worker caches.`,
          severity: 'warning',
          module: 'Storage',
          fix: {
            title: 'Clear Excessive Storage',
            steps: [
              'Open Settings → Privacy → Clear Browsing Data',
              'Select "Cached images and files" and "Site data"',
              'Clear data for specific sites that use excessive storage',
              'Review if any installed PWAs are caching too much data'
            ],
            autoApplicable: false
          }
        });
      }
    } catch (e) {}
  }

  // 4. IndexedDB check
  if (window.indexedDB) {
    try {
      const databases = await window.indexedDB.databases();
      if (databases && databases.length > 3) {
        findings.push({
          id: 'storage-many-idb',
          title: `${databases.length} IndexedDB Databases Found`,
          description: `Found ${databases.length} IndexedDB databases. Multiple databases can contain tracking data, cached credentials, or persistent malware components.`,
          severity: 'info',
          module: 'Storage',
          fix: {
            title: 'Review IndexedDB Data',
            steps: [
              'Open DevTools → Application → IndexedDB',
              'Review each database and its contents',
              'Delete databases you don\'t recognize or no longer need'
            ],
            autoApplicable: false
          }
        });
      }
    } catch (e) {}
  }

  return findings;
}
