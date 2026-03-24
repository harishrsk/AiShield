/**
 * Browser Security Scanner
 * Checks browser-level security configurations in real-time
 */
export async function scanBrowser() {
  const findings = [];

  // 1. Do Not Track
  const dnt = navigator.doNotTrack || window.doNotTrack;
  if (dnt !== '1') {
    findings.push({
      id: 'browser-dnt-disabled',
      title: 'Do Not Track is Disabled',
      description: 'Your browser is not sending "Do Not Track" signals to websites. While not all sites honor this, it\'s an important privacy signal that can reduce tracking.',
      severity: 'warning',
      module: 'Browser',
      fix: {
        title: 'Enable Do Not Track',
        steps: [
          'Open your browser Settings → Privacy & Security',
          'Enable the "Send Do Not Track request" or similar option',
          'Consider using privacy-focused browser extensions like uBlock Origin or Privacy Badger'
        ],
        autoApplicable: false
      }
    });
  } else {
    findings.push({
      id: 'browser-dnt-enabled',
      title: 'Do Not Track is Enabled',
      description: 'Your browser is sending Do Not Track signals to websites, indicating your privacy preference.',
      severity: 'safe',
      module: 'Browser',
      fix: null
    });
  }

  // 2. Cookie settings analysis
  const cookiesEnabled = navigator.cookieEnabled;
  if (cookiesEnabled) {
    // Check for third-party cookie behavior
    const existingCookies = document.cookie;
    const cookieCount = existingCookies ? existingCookies.split(';').length : 0;

    if (cookieCount > 10) {
      findings.push({
        id: 'browser-excess-cookies',
        title: `${cookieCount} Cookies Stored on This Site`,
        description: `This site has ${cookieCount} cookies stored in your browser. Excessive cookies can be used for tracking and may contain sensitive session data.`,
        severity: 'warning',
        module: 'Browser',
        fix: {
          title: 'Clear and Manage Cookies',
          steps: [
            'Clear cookies for this site: Settings → Cookies → Site Data',
            'Enable automatic cookie clearing when closing the browser',
            'Consider blocking third-party cookies in your browser settings'
          ],
          autoApplicable: true,
          autoAction: 'clear-cookies'
        }
      });
    }
  }

  // 3. JavaScript / WebRTC leak check
  try {
    if (window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection) {
      findings.push({
        id: 'browser-webrtc-leak',
        title: 'WebRTC IP Leak Risk',
        description: 'WebRTC is enabled in your browser and can reveal your real IP address even when using a VPN. Websites can use WebRTC to discover your local and public IP addresses.',
        severity: 'warning',
        module: 'Browser',
        fix: {
          title: 'Mitigate WebRTC Leaks',
          steps: [
            'Install a WebRTC leak prevention extension',
            'In Firefox: set media.peerconnection.enabled to false in about:config',
            'Verify your VPN provider offers WebRTC leak protection'
          ],
          autoApplicable: false
        }
      });
    }
  } catch (e) {}

  // 4. Referrer Policy
  const referrerMeta = document.querySelector('meta[name="referrer"]');
  const referrerPolicy = referrerMeta?.content || document.referrer;

  if (!referrerMeta || (referrerMeta.content !== 'no-referrer' && referrerMeta.content !== 'strict-origin')) {
    findings.push({
      id: 'browser-referrer-leak',
      title: 'Referrer Policy Not Strictly Configured',
      description: 'The current page does not enforce a strict referrer policy. Your browsing history could leak to third-party sites through the Referer header when you click links.',
      severity: 'info',
      module: 'Browser',
      fix: {
        title: 'Strengthen Referrer Policy',
        steps: [
          'Use a browser that enforces strict referrer policies by default (Firefox, Brave)',
          'Install a privacy extension that strips referrer headers',
          'Site owners should add: <meta name="referrer" content="strict-origin-when-cross-origin">'
        ],
        autoApplicable: false
      }
    });
  }

  // 5. Service Worker check (potential for persistence attacks)
  if ('serviceWorker' in navigator) {
    try {
      const registrations = await navigator.serviceWorker.getRegistrations();
      if (registrations.length > 0) {
        const swScopes = registrations.map(r => r.scope);
        findings.push({
          id: 'browser-service-workers',
          title: `${registrations.length} Service Worker(s) Active`,
          description: `Found ${registrations.length} active service worker(s) controlling: ${swScopes.join(', ')}. Malicious service workers can intercept network requests, cache harmful content, and persist across browser restarts.`,
          severity: registrations.length > 2 ? 'warning' : 'info',
          module: 'Browser',
          fix: {
            title: 'Review Service Workers',
            steps: [
              'Open DevTools (F12) → Application → Service Workers to review active workers',
              'Unregister any service workers from unfamiliar or untrusted origins',
              'Clear site data if you suspect a malicious service worker'
            ],
            autoApplicable: true,
            autoAction: 'unregister-sw'
          }
        });
      }
    } catch (e) {}
  }

  // 6. Check for insecure password fields on page
  const passwordFields = document.querySelectorAll('input[type="password"]');
  if (passwordFields.length > 0 && location.protocol !== 'https:') {
    findings.push({
      id: 'browser-password-insecure',
      title: 'Password Field on Insecure Page',
      description: 'This page contains password input fields but is served over an insecure HTTP connection. Passwords entered here can be intercepted.',
      severity: 'critical',
      module: 'Browser',
      fix: {
        title: 'Never Enter Passwords on HTTP',
        steps: [
          'Do not enter any passwords on this page',
          'Navigate to the HTTPS version of this site',
          'Report this to the site administrator'
        ],
        autoApplicable: false
      }
    });
  }

  return findings;
}
