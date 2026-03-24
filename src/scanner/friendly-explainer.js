/**
 * User-Friendly Explainer
 * Translates technical security findings into plain language
 * with humor, location info, and easy-to-understand descriptions
 */

/**
 * Maps for location identification
 */
const LOCATION_MAP = {
  'Network': { icon: '🌐', location: 'Your Internet Connection', area: 'Wi-Fi / Network settings' },
  'Browser': { icon: '🧭', location: 'Your Web Browser', area: 'Browser settings & privacy' },
  'Permissions': { icon: '🔐', location: 'App & Site Permissions', area: 'Browser permission settings' },
  'Storage': { icon: '💾', location: 'Browser Storage', area: 'Saved data in your browser' },
  'Connection': { icon: '🔗', location: 'Website Connections', area: 'How websites load content' },
  'Device': { icon: '📱', location: 'Your Device', area: 'Phone / computer hardware & software' }
};

/**
 * Severity descriptions in plain language
 */
const SEVERITY_VIBES = {
  critical: { emoji: '🚨', label: 'Big Yikes', color: 'var(--status-critical)', vibe: 'This needs fixing ASAP!' },
  warning: { emoji: '⚠️', label: 'Hmm, Not Great', color: 'var(--status-warning)', vibe: 'Worth fixing when you get a chance' },
  info: { emoji: '💡', label: 'FYI', color: 'var(--accent-cyan)', vibe: 'Good to know, no panic needed' },
  safe: { emoji: '✅', label: 'All Good!', color: 'var(--status-safe)', vibe: 'You\'re doing great here!' }
};

/**
 * Funny explanations keyed by finding pattern
 * Each has: simple explanation, where it is, funny reason
 */
const FUNNY_EXPLANATIONS = {
  // Network
  'net-no-https': {
    simple: 'The website you\'re on isn\'t using a secure connection. It\'s like sending a postcard instead of a sealed letter.',
    where: 'The current website\'s URL — it should start with https://',
    funny: 'This website said "encryption? nah, we trust everyone on the internet" 🤦'
  },
  'net-http-detected': {
    simple: 'Your connection isn\'t encrypted. Anyone on the same Wi-Fi could peek at what you\'re doing.',
    where: 'Your URL bar — look for the lock icon 🔒',
    funny: 'Your data is basically doing a naked run through the neighborhood 🏃‍♂️💨'
  },
  'net-slow-connection': {
    simple: 'Your internet is moving slower than expected. This can sometimes mean someone\'s messing with your connection.',
    where: 'Your Wi-Fi or mobile data connection',
    funny: 'Your internet speed is giving "loading screen from 2005" energy 🐌'
  },
  'net-wifi-check': {
    simple: 'Your Wi-Fi network might not have the strongest security settings.',
    where: 'Your router settings (usually at 192.168.1.1)',
    funny: 'Your Wi-Fi password is probably on a sticky note somewhere, and the universe knows it 😅'
  },
  'net-save-data': {
    simple: 'Data Saver mode is on. Some security features might be skipped to save bandwidth.',
    where: 'Phone Settings → Data Usage → Data Saver',
    funny: 'Your phone is being so cheap with data that it skipped some security checks 💸'
  },
  'net-dns-slow': {
    simple: 'DNS lookups are slow. This could mean your internet provider is routing you through sketchy servers.',
    where: 'Network settings → DNS configuration',
    funny: 'Your DNS is taking a coffee break every time you visit a website ☕🐢'
  },

  // Browser
  'browser-dnt-disabled': {
    simple: '"Do Not Track" is turned off. Websites are free to follow you around like a lost puppy.',
    where: 'Browser Settings → Privacy & Security → "Send Do Not Track request"',
    funny: 'Every website is stalking you and you basically said "yeah, that\'s fine" 👀'
  },
  'browser-webrtc-leak': {
    simple: 'WebRTC is leaking your real IP address. Even if you use a VPN, websites can see who you really are.',
    where: 'Browser Settings → Privacy → WebRTC settings (or use a browser extension)',
    funny: 'Your browser is gossiping about your real address to every website you visit 🗣️'
  },
  'browser-referrer-leak': {
    simple: 'Your browser tells every new website which website you came from. It\'s like a GPS trail of your browsing.',
    where: 'Browser Settings → Privacy → Referrer Policy',
    funny: 'Your browser has zero chill — it tells everyone where you\'ve been, like a chatty taxi driver 🚕💬'
  },
  'browser-excess-cookies': {
    simple: 'You have a LOT of cookies stored. Each one is a small tracker that remembers something about you.',
    where: 'Browser Settings → Privacy → Cookies & Site Data → Clear Data',
    funny: 'Your browser has been accepting cookies like it\'s at an all-you-can-eat buffet 🍪🍪🍪'
  },
  'browser-service-workers': {
    simple: 'Background scripts are running even when you\'re not on those websites. They can do things without you knowing.',
    where: 'Browser DevTools → Application → Service Workers (or clear site data)',
    funny: 'Some websites left little minions running in your browser on her day off 🧹🤖'
  },

  // Permissions
  'perm-geolocation': {
    simple: 'A website knows your exact location. It can track where you are right now.',
    where: 'Browser Settings → Privacy → Site Settings → Location',
    funny: 'You gave a website your location and now it knows you\'re reading this from the bathroom 🚽📍'
  },
  'perm-camera': {
    simple: 'A website has access to your camera. It could technically peek at you anytime.',
    where: 'Browser Settings → Privacy → Site Settings → Camera',
    funny: 'Some website can see you right now. Hope you\'re camera-ready! 📸😳'
  },
  'perm-microphone': {
    simple: 'A website can listen through your microphone. Yes, it can hear you.',
    where: 'Browser Settings → Privacy → Site Settings → Microphone',
    funny: 'A website is listening. Every. Word. You say. Even the singing in the shower 🎤🚿'
  },
  'perm-notifications': {
    simple: 'You\'ve allowed websites to send you push notifications. Expect random popups.',
    where: 'Browser Settings → Privacy → Site Settings → Notifications',
    funny: '"Yes, I DO want 47 notification popups from sites I visited once in 2019" — Said no one ever 🔔💀'
  },
  'perm-clipboard-read': {
    simple: 'A website can read what you just copied. Passwords, addresses, messages — everything on your clipboard.',
    where: 'Browser Settings → Privacy → Site Settings → Clipboard',
    funny: 'You copied a password and a website just went "ooh, don\'t mind if I do!" 📋👁️'
  },
  'perm-clipboard-write': {
    simple: 'A website can change what\'s on your clipboard. It could swap a crypto address you copied with a fake one.',
    where: 'Browser Settings → Privacy → Site Settings → Clipboard',
    funny: 'A website is playing switcheroo with your clipboard. Paste at your own risk! 🎰'
  },
  'perm-excessive': {
    simple: 'You\'ve given TOO many permissions to websites. It\'s like giving your house keys to the pizza delivery guy.',
    where: 'Browser Settings → Privacy → Site Settings → Review all permissions',
    funny: 'You said YES to so many permissions that your browser thinks you\'re the most trusting person alive 🏅😇'
  },

  // Storage
  'storage-sensitive-ls': {
    simple: 'Something that looks like a password, token, or key is saved in your browser\'s local storage — in plain text!',
    where: 'This website\'s stored data (clear it in Browser Settings → Site Data)',
    funny: 'Someone left a password lying around in your browser like a spare key under the doormat 🗝️🚪'
  },
  'storage-sensitive-ss': {
    simple: 'Sensitive-looking data found in session storage. It disappears when you close the tab, but until then it\'s exposed.',
    where: 'The current browser tab\'s temporary storage',
    funny: 'Your secrets are stored in a place that\'s about as secure as a paper bag 📄💨'
  },
  'storage-large-ls': {
    simple: 'A LOT of data is stored in your browser. The more data, the bigger the target for attackers.',
    where: 'Browser Settings → Privacy → Site Data → View stored data',
    funny: 'Your browser is hoarding data like a digital pack rat. Time for spring cleaning! 🧹📦'
  },
  'storage-many-idb': {
    simple: 'Multiple databases are stored in your browser. Websites are saving complex data locally.',
    where: 'Browser DevTools → Application → IndexedDB',
    funny: 'Your browser has more databases than a small startup. It\'s basically running a data center at this point 🏢'
  },

  // Connection
  'conn-mixed-content': {
    simple: 'This page loads some things over a secure connection and some over an insecure one. The insecure parts are vulnerable.',
    where: 'The current website — some images, scripts, or fonts use http:// instead of https://',
    funny: 'This website is like wearing a bulletproof vest but leaving the back open. Smart! 🦺🤷'
  },
  'conn-many-third-party': {
    simple: 'This page connects to lots of other companies\' servers. Each one gets a peek at your visit.',
    where: 'The current website pulls content from multiple external servers',
    funny: 'You visited 1 website but said hello to 15 companies. It\'s a party you didn\'t know you were hosting! 🎉👥'
  },
  'conn-no-csp': {
    simple: 'This website has no Content Security Policy. It\'s like a nightclub with no bouncer.',
    where: 'The website\'s server configuration (not something you can fix, but good to know)',
    funny: 'This website\'s security policy? "Whatever, let anyone in." Bold strategy, Bob 🚪😎'
  },
  'conn-tls-reused': {
    simple: 'Your secure connection was reused from a previous visit. This is actually a good sign!',
    where: 'Your HTTPS connection to this site',
    funny: 'Your browser remembered the secret handshake from last time. Efficient! 🤝✨'
  },

  // Device
  'device-mobile': {
    simple: 'You\'re on a phone! Mobile devices face more risks from apps, smaller screens (harder to spot phishing), and shared Wi-Fi.',
    where: 'Your phone — the thing you\'re holding right now',
    funny: 'Mobile browsing: all the internet risks, but on a screen the size of a playing card 🃏📱'
  },
  'device-old-browser': {
    simple: 'Your browser is outdated. Old browsers have known security holes that hackers love.',
    where: 'Browser menu → Help → About → Update',
    funny: 'Your browser is so old it probably still remembers dial-up internet. Please update! 📞👴'
  },
  'device-old-firefox': {
    simple: 'Your Firefox is behind on updates. Mozilla releases security patches regularly — you\'re missing some.',
    where: 'Firefox menu → Help → About Firefox → Update',
    funny: 'Your Firefox is living in the past. It\'s giving "I still use a flip phone" energy 📟'
  },
  'device-low-memory': {
    simple: 'Your device has limited RAM. This can make it easier for certain attacks that exploit memory pressure.',
    where: 'Your device hardware',
    funny: 'Your device memory is tighter than your jeans after Thanksgiving dinner 🦃👖'
  },
  'device-low-cores': {
    simple: 'Your device has a limited CPU. Cryptojacking attacks (mining crypto using your device) are more noticeable on slower hardware.',
    where: 'Your device hardware',
    funny: 'Your CPU is so busy it might file a complaint with HR for overwork 💼😤'
  },
  'device-bluetooth-api': {
    simple: 'Your browser supports Web Bluetooth. Websites could potentially talk to your Bluetooth devices.',
    where: 'Browser Settings → Site Settings → Bluetooth',
    funny: 'Websites want to connect to your Bluetooth. No, random-quiz-site, you cannot access my headphones 🎧🚫'
  },
  'device-webusb': {
    simple: 'Your browser supports WebUSB. Websites could potentially interact with USB devices you plug in.',
    where: 'Browser Settings → Site Settings → USB devices',
    funny: 'Websites can talk to your USB devices. "Hey USB drive, got any secrets?" 🔌🕵️'
  },
  'device-wake-lock': {
    simple: 'Websites can keep your screen awake. Sounds innocent, but it can drain your battery from background tabs.',
    where: 'Browser permissions for screen wake lock',
    funny: 'A website is keeping your screen on like a clingy ex who won\'t let you sleep 💤📱'
  }
};

/**
 * Fallback funny lines for unknown findings
 */
const FALLBACK_FUNNYLINES = [
  'Even we\'re a bit confused by this one, but better safe than sorry! 🤷‍♂️',
  'The internet was a mistake, and this finding proves it 🌐😬',
  'Somewhere, a hacker just smiled. Let\'s fix that. 😈→😇',
  'Your browser just whispered "help me" 🥺',
  'This is why we can\'t have nice things on the internet 🖥️😤'
];

/**
 * Generate user-friendly explanation for a finding
 */
export function getUserFriendlyExplanation(finding) {
  const loc = LOCATION_MAP[finding.module] || { icon: '❓', location: 'Unknown', area: 'Somewhere in your system' };
  const severity = SEVERITY_VIBES[finding.severity] || SEVERITY_VIBES.info;

  // Try to find a matching explanation
  let explanation = FUNNY_EXPLANATIONS[finding.id];

  // If no exact match, try fuzzy matching
  if (!explanation) {
    const partialKey = Object.keys(FUNNY_EXPLANATIONS).find(key =>
      finding.id?.includes(key) || key.includes(finding.id?.split('-').slice(0, 2).join('-'))
    );
    explanation = partialKey ? FUNNY_EXPLANATIONS[partialKey] : null;
  }

  // Fallback
  if (!explanation) {
    explanation = {
      simple: finding.description || 'A potential security concern was found on your device.',
      where: `${loc.area}`,
      funny: FALLBACK_FUNNYLINES[Math.abs(hashStr(finding.id || '')) % FALLBACK_FUNNYLINES.length]
    };
  }

  return {
    ...explanation,
    location: loc,
    severity,
    title: finding.title,
    module: finding.module,
    id: finding.id,
    findingSeverity: finding.severity
  };
}

/**
 * Generate all user-friendly explanations for findings
 */
export function generateAllExplanations(findings) {
  return findings
    .filter(f => f.severity !== 'safe')
    .map(f => getUserFriendlyExplanation(f));
}

/**
 * Simple string hash for deterministic random selection
 */
function hashStr(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash) + str.charCodeAt(i);
    hash |= 0;
  }
  return hash;
}
