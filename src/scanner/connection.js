/**
 * Connection Security Analyzer
 * Checks TLS, mixed content, and resource loading security
 */
export async function scanConnection() {
  const findings = [];

  // 1. Analyze performance entries for mixed content and insecure resources
  try {
    const entries = performance.getEntriesByType('resource');
    const insecureResources = entries.filter(e =>
      e.name.startsWith('http://') && !e.name.includes('localhost') && !e.name.includes('127.0.0.1')
    );

    if (insecureResources.length > 0) {
      const domains = [...new Set(insecureResources.map(r => {
        try { return new URL(r.name).hostname; } catch { return 'unknown'; }
      }))];

      findings.push({
        id: 'conn-mixed-content',
        title: `${insecureResources.length} Insecure Resource(s) Loaded`,
        description: `This page loads ${insecureResources.length} resource(s) over insecure HTTP from: ${domains.slice(0, 3).join(', ')}${domains.length > 3 ? ` and ${domains.length - 3} more domains` : ''}. Mixed content can be intercepted and modified by attackers.`,
        severity: 'critical',
        module: 'Connection',
        fix: {
          title: 'Block Mixed Content',
          steps: [
            'Enable "Block insecure content" in browser Settings → Security',
            'Report mixed content issues to the website administrator',
            'Use a browser extension that upgrades HTTP requests to HTTPS'
          ],
          autoApplicable: false
        }
      });
    }

    // 2. Check for third-party resources (tracking / supply chain risk)
    const currentHost = location.hostname;
    const thirdPartyDomains = new Set();
    entries.forEach(e => {
      try {
        const host = new URL(e.name).hostname;
        if (host !== currentHost && !host.endsWith('.' + currentHost)) {
          thirdPartyDomains.add(host);
        }
      } catch {}
    });

    if (thirdPartyDomains.size > 10) {
      findings.push({
        id: 'conn-many-third-party',
        title: `${thirdPartyDomains.size} Third-Party Domains Contacted`,
        description: `This page communicates with ${thirdPartyDomains.size} external domains. Each third-party connection is a potential data leak or supply-chain attack vector. Domains include: ${[...thirdPartyDomains].slice(0, 4).join(', ')}...`,
        severity: 'warning',
        module: 'Connection',
        fix: {
          title: 'Reduce Third-Party Exposure',
          steps: [
            'Install an ad/tracker blocker (uBlock Origin, Brave browser)',
            'Review and block unnecessary third-party connections',
            'Use Firefox with Enhanced Tracking Protection set to Strict'
          ],
          autoApplicable: false
        }
      });
    } else if (thirdPartyDomains.size > 0) {
      findings.push({
        id: 'conn-third-party-info',
        title: `${thirdPartyDomains.size} Third-Party Connection(s)`,
        description: `This page communicates with ${thirdPartyDomains.size} external domain(s). This is within normal range but worth monitoring.`,
        severity: 'info',
        module: 'Connection',
        fix: null
      });
    }
  } catch (e) {}

  // 3. Check TLS via Security State (available in some contexts)
  try {
    if (location.protocol === 'https:') {
      // Try to detect TLS version from performance timing
      const navEntry = performance.getEntriesByType('navigation')[0];
      if (navEntry) {
        const tlsTime = navEntry.secureConnectionStart;
        if (tlsTime === 0 && location.protocol === 'https:') {
          // Connection was reused, TLS already negotiated
          findings.push({
            id: 'conn-tls-reused',
            title: 'TLS Connection Reused',
            description: 'The secure connection was established via TLS session resumption, which indicates persistent HTTPS connectivity.',
            severity: 'safe',
            module: 'Connection',
            fix: null
          });
        } else if (tlsTime > 0) {
          const tlsHandshakeDuration = navEntry.connectEnd - tlsTime;
          if (tlsHandshakeDuration > 500) {
            findings.push({
              id: 'conn-slow-tls',
              title: 'Slow TLS Handshake',
              description: `TLS handshake took ${Math.round(tlsHandshakeDuration)}ms. Slow handshakes can indicate an outdated TLS version (TLS 1.0/1.1) or weak cipher suites being negotiated.`,
              severity: 'warning',
              module: 'Connection',
              fix: {
                title: 'Improve TLS Performance',
                steps: [
                  'Ensure your browser supports TLS 1.3 (latest version)',
                  'Update your browser to the latest version',
                  'Contact the site administrator about upgrading their TLS configuration'
                ],
                autoApplicable: false
              }
            });
          } else {
            findings.push({
              id: 'conn-tls-good',
              title: 'Fast TLS Handshake',
              description: `Secure TLS connection established in ${Math.round(tlsHandshakeDuration)}ms. This suggests modern TLS (likely 1.3) with strong cipher suites.`,
              severity: 'safe',
              module: 'Connection',
              fix: null
            });
          }
        }
      }
    }
  } catch (e) {}

  // 4. Check Content Security Policy
  const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  if (!cspMeta) {
    findings.push({
      id: 'conn-no-csp',
      title: 'No Content Security Policy Detected',
      description: 'This page does not have a Content Security Policy (CSP). Without CSP, the page is more vulnerable to cross-site scripting (XSS) attacks, as any script can execute.',
      severity: 'info',
      module: 'Connection',
      fix: {
        title: 'Content Security Policy',
        steps: [
          'This is primarily a server-side configuration',
          'Use a browser that enforces strict content policies (Firefox, Brave)',
          'Install a security extension that adds CSP protections'
        ],
        autoApplicable: false
      }
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'conn-secure',
      title: 'Connection Security Looks Good',
      description: 'No mixed content or insecure connections detected on this page.',
      severity: 'safe',
      module: 'Connection',
      fix: null
    });
  }

  return findings;
}
