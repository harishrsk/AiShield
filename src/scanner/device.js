/**
 * Device Security Scanner
 * Checks device-level security indicators
 */
export async function scanDevice() {
  const findings = [];

  // 1. Platform info and user agent analysis
  const ua = navigator.userAgent;
  const platform = navigator.platform || 'unknown';

  // Detect outdated or vulnerable browsers
  const isOldChrome = /Chrome\/(\d+)/.exec(ua);
  if (isOldChrome) {
    const chromeVer = parseInt(isOldChrome[1]);
    if (chromeVer < 120) {
      findings.push({
        id: 'device-old-browser',
        title: 'Outdated Browser Version Detected',
        description: `You're using Chrome ${chromeVer}. Outdated browsers contain known security vulnerabilities that are actively exploited. The latest Chrome is 130+.`,
        severity: 'critical',
        module: 'Device',
        fix: {
          title: 'Update Your Browser',
          steps: [
            'Open Chrome → Menu (⋮) → Help → About Google Chrome',
            'Chrome will automatically check for and install updates',
            'Restart the browser after updating',
            'Enable automatic updates to stay protected'
          ],
          autoApplicable: false
        }
      });
    }
  }

  const isOldFirefox = /Firefox\/(\d+)/.exec(ua);
  if (isOldFirefox) {
    const ffVer = parseInt(isOldFirefox[1]);
    if (ffVer < 120) {
      findings.push({
        id: 'device-old-firefox',
        title: 'Outdated Firefox Browser Detected',
        description: `Firefox ${ffVer} is outdated. Update to the latest version to patch known security vulnerabilities.`,
        severity: 'critical',
        module: 'Device',
        fix: {
          title: 'Update Firefox',
          steps: [
            'Open Firefox → Menu → Help → About Firefox',
            'Firefox will check for and install updates automatically',
            'Restart Firefox after updating'
          ],
          autoApplicable: false
        }
      });
    }
  }

  // 2. Device memory (low memory = more susceptible to DoS)
  if (navigator.deviceMemory) {
    if (navigator.deviceMemory < 4) {
      findings.push({
        id: 'device-low-memory',
        title: `Low Device Memory (${navigator.deviceMemory} GB)`,
        description: `Your device reports ${navigator.deviceMemory} GB of RAM. Low memory devices are more vulnerable to denial-of-service attacks from resource-heavy malicious pages and may have limited security feature support.`,
        severity: 'info',
        module: 'Device',
        fix: {
          title: 'Optimize for Low Memory',
          steps: [
            'Close unused browser tabs to free memory',
            'Use a lightweight browser or enable lite mode',
            'Install an ad blocker to reduce page resource consumption',
            'Avoid opening multiple heavy web applications simultaneously'
          ],
          autoApplicable: false
        }
      });
    } else {
      findings.push({
        id: 'device-good-memory',
        title: `Adequate Device Memory (${navigator.deviceMemory} GB)`,
        description: 'Your device has sufficient memory to run security features effectively.',
        severity: 'safe',
        module: 'Device',
        fix: null
      });
    }
  }

  // 3. Hardware concurrency (detect resource-limited devices)
  const cores = navigator.hardwareConcurrency;
  if (cores && cores < 4) {
    findings.push({
      id: 'device-low-cores',
      title: `Limited Processing Power (${cores} cores)`,
      description: `Your device has ${cores} CPU core(s). Cryptojacking attacks the mine cryptocurrency using your CPU, which can severely impact low-core devices.`,
      severity: 'info',
      module: 'Device',
      fix: {
        title: 'Protect Against Cryptojacking',
        steps: [
          'Install an ad/script blocker that detects coin miners',
          'Monitor CPU usage in your device\'s task manager',
          'Close tabs that cause unusual CPU spikes',
          'Use browser extensions like "No Coin" to block mining scripts'
        ],
        autoApplicable: false
      }
    });
  }

  // 4. Screen orientation / lock detection
  if (screen.orientation) {
    // Check screen lock status
    try {
      if ('wakeLock' in navigator) {
        findings.push({
          id: 'device-wake-lock',
          title: 'Screen Wake Lock API Available',
          description: 'Websites can request to keep your screen on via Wake Lock API. Malicious sites could abuse this to keep the screen active and drain your battery.',
          severity: 'info',
          module: 'Device',
          fix: {
            title: 'Manage Wake Lock',
            steps: [
              'Review site permissions that might keep your screen on',
              'Close tabs when not in use to prevent battery drain',
              'Ensure your screen auto-lock timeout is set (30s - 2min recommended)'
            ],
            autoApplicable: false
          }
        });
      }
    } catch (e) {}
  }

  // 5. Touch device detection (mobile-specific risks)
  const isTouchDevice = 'ontouchstart' in window || navigator.maxTouchPoints > 0;
  const isMobile = /Android|iPhone|iPad|iPod|Mobile/i.test(ua);

  if (isMobile) {
    findings.push({
      id: 'device-mobile',
      title: 'Mobile Device Detected',
      description: 'You\'re on a mobile device. Mobile browsers have different security models and may be more susceptible to tap-jacking, overlay attacks, and phishing via shortened URLs.',
      severity: 'info',
      module: 'Device',
      fix: {
        title: 'Mobile Security Best Practices',
        steps: [
          'Keep your mobile OS and browser updated to the latest version',
          'Be cautious of shortened URLs and unexpected redirects',
          'Enable biometric authentication (fingerprint/face unlock)',
          'Install apps only from official app stores (Google Play, App Store)'
        ],
        autoApplicable: false
      }
    });
  }

  // 6. Bluetooth API exposure
  if ('bluetooth' in navigator) {
    findings.push({
      id: 'device-bluetooth-api',
      title: 'Web Bluetooth API Available',
      description: 'Your browser supports the Web Bluetooth API, which allows websites to communicate with nearby Bluetooth devices. This could be exploited to scan for or connect to your devices.',
      severity: 'warning',
      module: 'Device',
      fix: {
        title: 'Manage Bluetooth Exposure',
        steps: [
          'Disable Bluetooth when not in use',
          'Only pair with trusted devices',
          'Deny Bluetooth access requests from unfamiliar websites',
          'In Chrome: chrome://flags → disable "Web Bluetooth" if not needed'
        ],
        autoApplicable: false
      }
    });
  }

  // 7. USB API check
  if ('usb' in navigator) {
    findings.push({
      id: 'device-webusb',
      title: 'WebUSB API Available',
      description: 'Your browser supports the WebUSB API. Malicious websites could potentially interact with USB devices connected to your system.',
      severity: 'info',
      module: 'Device',
      fix: {
        title: 'Manage USB Access',
        steps: [
          'Only grant USB access to trusted websites',
          'Review USB permissions in browser settings',
          'Disconnect sensitive USB devices when browsing untrusted sites'
        ],
        autoApplicable: false
      }
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'device-secure',
      title: 'Device Security OK',
      description: 'No immediate device-level security concerns detected.',
      severity: 'safe',
      module: 'Device',
      fix: null
    });
  }

  return findings;
}
