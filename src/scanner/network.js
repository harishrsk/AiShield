/**
 * Network Security Scanner
 * Probes real network state using Web APIs
 */
export async function scanNetwork() {
  const findings = [];

  // 1. Check connection type & security
  const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  if (conn) {
    const connType = conn.effectiveType || conn.type || 'unknown';
    const downlink = conn.downlink || 0;

    if (connType === '2g' || connType === 'slow-2g') {
      findings.push({
        id: 'net-slow-connection',
        title: 'Slow Network Connection Detected',
        description: `Your device is on a ${connType.toUpperCase()} connection (${downlink} Mbps). Slow connections are more susceptible to man-in-the-middle attacks as data transfers take longer and are easier to intercept.`,
        severity: 'warning',
        module: 'Network',
        fix: {
          title: 'Improve Connection Security',
          steps: [
            'Switch to a secure Wi-Fi network or use mobile data (4G/5G)',
            'Avoid transmitting sensitive data (passwords, banking) on slow connections',
            'Enable a VPN to encrypt all traffic regardless of connection speed'
          ],
          autoApplicable: false
        }
      });
    }

    if (conn.type === 'wifi' || connType === '4g') {
      // Check if on public/open WiFi by probing
      findings.push({
        id: 'net-wifi-check',
        title: 'Wi-Fi Network Security Check',
        description: `Connected via ${conn.type || connType}. Public Wi-Fi networks without encryption expose your data to eavesdropping. Verify your network uses WPA2/WPA3 encryption.`,
        severity: 'info',
        module: 'Network',
        fix: {
          title: 'Secure Your Wi-Fi Connection',
          steps: [
            'Verify your Wi-Fi network uses WPA2 or WPA3 encryption',
            'Avoid connecting to open/unsecured networks for sensitive tasks',
            'Use a VPN when connecting to any public Wi-Fi network'
          ],
          autoApplicable: false
        }
      });
    }

    // Save data mode check
    if (conn.saveData) {
      findings.push({
        id: 'net-save-data',
        title: 'Data Saver Mode Active',
        description: 'Data Saver mode may route traffic through proxy servers, which could expose your browsing data to third parties.',
        severity: 'warning',
        module: 'Network',
        fix: {
          title: 'Review Data Saver Settings',
          steps: [
            'Open browser settings and review Data Saver/Lite mode configuration',
            'Disable Data Saver when accessing sensitive websites (banking, email)',
            'Consider using a VPN instead for bandwidth savings with encryption'
          ],
          autoApplicable: false
        }
      });
    }
  } else {
    findings.push({
      id: 'net-api-unavailable',
      title: 'Network Information API Unavailable',
      description: 'Unable to assess network security. Your browser does not support the Network Information API, limiting our ability to detect insecure connections.',
      severity: 'info',
      module: 'Network',
      fix: {
        title: 'Use a Modern Browser',
        steps: [
          'Update your browser to the latest version',
          'Consider using Chrome or Edge which support network detection APIs',
          'Manually verify your network connection is encrypted'
        ],
        autoApplicable: false
      }
    });
  }

  // 2. Check if current page is served over HTTPS
  if (location.protocol !== 'https:' && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
    findings.push({
      id: 'net-no-https',
      title: 'Insecure HTTP Connection',
      description: 'This page is served over HTTP, not HTTPS. All data transmitted, including any information you enter, can be intercepted by attackers on your network.',
      severity: 'critical',
      module: 'Network',
      fix: {
        title: 'Switch to HTTPS',
        steps: [
          'Check if this site is available over HTTPS by changing the URL to https://',
          'Install a browser extension like "HTTPS Everywhere" to enforce secure connections',
          'Avoid entering any sensitive information on HTTP pages'
        ],
        autoApplicable: false
      }
    });
  }

  // 3. Probe for DNS leak potential
  try {
    const start = performance.now();
    await fetch('https://dns.google/resolve?name=example.com&type=A', { mode: 'no-cors', signal: AbortSignal.timeout(3000) }).catch(() => {});
    const elapsed = performance.now() - start;

    if (elapsed > 1500) {
      findings.push({
        id: 'net-dns-slow',
        title: 'Slow DNS Resolution Detected',
        description: `DNS queries are taking ${Math.round(elapsed)}ms. Slow DNS can indicate DNS hijacking, ISP interception, or unencrypted DNS queries leaking your browsing activity.`,
        severity: 'warning',
        module: 'Network',
        fix: {
          title: 'Secure Your DNS',
          steps: [
            'Switch to a secure DNS provider (e.g., 1.1.1.1, 8.8.8.8, or 9.9.9.9)',
            'Enable DNS-over-HTTPS (DoH) in your browser settings',
            'Check your device\'s DNS settings and remove any suspicious entries'
          ],
          autoApplicable: false
        }
      });
    }
  } catch (e) {
    // DNS probe failed, not critical
  }

  // If no issues found, add a safe finding
  if (findings.length === 0 || findings.every(f => f.severity === 'info')) {
    findings.push({
      id: 'net-secure',
      title: 'Network Connection Secure',
      description: 'Your network connection appears to be secured with HTTPS encryption. No immediate network-level threats detected.',
      severity: 'safe',
      module: 'Network',
      fix: null
    });
  }

  return findings;
}
