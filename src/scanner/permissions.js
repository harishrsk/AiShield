/**
 * Permission Auditor
 * Checks granted permissions using the Permissions API
 */

const PERMISSION_CHECKS = [
  {
    name: 'geolocation',
    label: 'Location Access',
    icon: '📍',
    riskDescription: 'Location access can reveal your physical whereabouts, home address, workplace, and daily routines to apps and websites.',
    fixSteps: [
      'Go to Settings → Privacy → Location Services',
      'Review which apps and sites have location permission',
      'Set location to "While Using" instead of "Always" for apps that need it',
      'Deny location access to apps that don\'t need it'
    ]
  },
  {
    name: 'camera',
    label: 'Camera Access',
    icon: '📷',
    riskDescription: 'Camera access allows websites to capture photos and video without explicit notification. Malicious sites could secretly record you.',
    fixSteps: [
      'Go to Settings → Privacy → Camera',
      'Review which sites have camera permission',
      'Revoke camera access for sites that don\'t need it',
      'Use a camera cover when not actively video calling'
    ]
  },
  {
    name: 'microphone',
    label: 'Microphone Access',
    icon: '🎤',
    riskDescription: 'Microphone access allows websites to listen to audio, potentially recording private conversations without your knowledge.',
    fixSteps: [
      'Go to Settings → Privacy → Microphone',
      'Review which sites have microphone permission',
      'Revoke microphone access for sites that don\'t need it',
      'Only grant microphone access during active voice/video calls'
    ]
  },
  {
    name: 'notifications',
    label: 'Push Notifications',
    icon: '🔔',
    riskDescription: 'Notification permissions can be abused to deliver phishing attacks, malware links, and spam directly to your device.',
    fixSteps: [
      'Go to Settings → Notifications → Site Notifications',
      'Review which sites can send you notifications',
      'Block notifications from unfamiliar or suspicious sites',
      'Only allow notifications from trusted services you actively use'
    ]
  },
  {
    name: 'clipboard-read',
    label: 'Clipboard Read Access',
    icon: '📋',
    riskDescription: 'Clipboard read access allows websites to see everything you copy, including passwords, credit card numbers, and private messages.',
    fixSteps: [
      'Review browser permissions for clipboard access',
      'Avoid copying sensitive data when untrusted sites are open',
      'Use a clipboard manager that auto-clears after a timeout',
      'Deny clipboard access to sites that don\'t need it'
    ]
  },
  {
    name: 'clipboard-write',
    label: 'Clipboard Write Access',
    icon: '✏️',
    riskDescription: 'Clipboard write access allows websites to modify your clipboard content, potentially replacing copied wallet addresses or URLs with malicious ones.',
    fixSteps: [
      'Review clipboard write permissions in browser settings',
      'Always verify pasted content, especially cryptocurrency addresses and URLs',
      'Deny clipboard write access to untrusted sites'
    ]
  }
];

export async function scanPermissions() {
  const findings = [];
  let grantedCount = 0;

  for (const perm of PERMISSION_CHECKS) {
    try {
      const status = await navigator.permissions.query({ name: perm.name });

      if (status.state === 'granted') {
        grantedCount++;
        findings.push({
          id: `perm-${perm.name}-granted`,
          title: `${perm.label} Granted`,
          description: `${perm.icon} ${perm.riskDescription}`,
          severity: perm.name === 'notifications' ? 'info' : 'warning',
          module: 'Permissions',
          fix: {
            title: `Review ${perm.label} Permission`,
            steps: perm.fixSteps,
            autoApplicable: perm.name === 'notifications',
            autoAction: `revoke-${perm.name}`
          }
        });
      } else if (status.state === 'prompt') {
        // Permission not yet decided - good
        findings.push({
          id: `perm-${perm.name}-prompt`,
          title: `${perm.label} Not Yet Granted`,
          description: `${perm.icon} ${perm.label} permission has not been granted. You will be asked before any site can access this.`,
          severity: 'safe',
          module: 'Permissions',
          fix: null
        });
      }
    } catch (e) {
      // Permission query not supported for this type
    }
  }

  if (grantedCount >= 3) {
    findings.unshift({
      id: 'perm-excessive',
      title: `${grantedCount} Permissions Granted to Sites`,
      description: `You have ${grantedCount} sensitive permissions granted across sites. Each represents a potential attack surface. Review and minimize permissions to reduce your exposure.`,
      severity: 'critical',
      module: 'Permissions',
      fix: {
        title: 'Audit All Permissions',
        steps: [
          'Open browser Settings → Site Settings → Permissions',
          'Review each permission category (Location, Camera, Mic, Notifications)',
          'Revoke all permissions you don\'t actively need',
          'Set your default to "Ask before granting" for all permissions'
        ],
        autoApplicable: false
      }
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: 'perm-clean',
      title: 'Permissions Well Managed',
      description: 'No excessive permissions detected. Your browser permission settings appear to be properly configured.',
      severity: 'safe',
      module: 'Permissions',
      fix: null
    });
  }

  return findings;
}
