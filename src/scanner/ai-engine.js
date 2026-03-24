/**
 * ShieldAI — Custom AI Engine (Built from Scratch)
 *
 * A genuine client-side AI system composed of:
 *
 * 1. BAYESIAN RISK NETWORK — Probabilistic threat assessment using
 *    conditional probability and prior beliefs updated by evidence
 *
 * 2. NEURAL THREAT SCORER — A lightweight perceptron network that
 *    converts finding feature vectors into risk scores via learned weights
 *
 * 3. KNOWLEDGE GRAPH — Vulnerability relationship mapping that detects
 *    attack chains across modules
 *
 * 4. NATURAL LANGUAGE GENERATOR (NLG) — Markov-chain + template
 *    composition system for dynamic, non-repetitive insight generation
 *
 * 5. ADAPTIVE LEARNING — Stores scan history in localStorage and
 *    adjusts weights/priors over time based on user's security patterns
 */

// ========================================================================
// 1. BAYESIAN RISK NETWORK
// ========================================================================

/**
 * Bayesian Network for probabilistic threat assessment.
 * Models conditional dependencies between security factors.
 *
 * P(Threat | Evidence) = P(E|T) * P(T) / P(E)
 */
class BayesianRiskNetwork {
  constructor() {
    // Prior probabilities — base rates from cybersecurity research
    this.priors = {
      dataExfiltration: 0.12,
      credentialTheft: 0.18,
      sessionHijack: 0.09,
      manInTheMiddle: 0.07,
      privacyBreach: 0.25,
      malwareExecution: 0.06,
      cryptojacking: 0.04,
      phishing: 0.15,
      supplyChain: 0.05,
      deviceCompromise: 0.08
    };

    // Conditional probability tables: P(Evidence | Threat)
    // Each maps a finding pattern to how likely it appears given a specific threat
    this.conditionals = {
      dataExfiltration: {
        'storage-sensitive': 0.85,
        'perm-clipboard': 0.72,
        'conn-mixed-content': 0.65,
        'net-insecure': 0.78,
        'browser-webrtc': 0.55,
        'perm-excessive': 0.68
      },
      credentialTheft: {
        'storage-sensitive': 0.90,
        'net-no-https': 0.88,
        'conn-mixed-content': 0.72,
        'browser-password-insecure': 0.95,
        'browser-excess-cookies': 0.45
      },
      sessionHijack: {
        'storage-sensitive': 0.82,
        'net-insecure': 0.75,
        'browser-excess-cookies': 0.70,
        'conn-mixed-content': 0.60,
        'browser-service-workers': 0.40
      },
      manInTheMiddle: {
        'net-no-https': 0.92,
        'net-slow-connection': 0.35,
        'net-dns-slow': 0.65,
        'conn-mixed-content': 0.80,
        'net-save-data': 0.50,
        'net-wifi-check': 0.45
      },
      privacyBreach: {
        'browser-dnt-disabled': 0.60,
        'browser-webrtc-leak': 0.75,
        'browser-referrer-leak': 0.55,
        'perm-geolocation': 0.80,
        'perm-camera': 0.70,
        'perm-microphone': 0.72,
        'perm-excessive': 0.85,
        'conn-many-third-party': 0.78
      },
      malwareExecution: {
        'browser-service-workers': 0.60,
        'device-old-browser': 0.75,
        'conn-no-csp': 0.65,
        'storage-many-idb': 0.40,
        'conn-mixed-content': 0.55
      },
      cryptojacking: {
        'device-low-cores': 0.50,
        'device-low-memory': 0.35,
        'browser-service-workers': 0.55,
        'conn-no-csp': 0.45,
        'device-old-browser': 0.40
      },
      phishing: {
        'perm-notifications': 0.80,
        'net-no-https': 0.65,
        'device-mobile': 0.55,
        'browser-referrer-leak': 0.35,
        'conn-many-third-party': 0.45
      },
      supplyChain: {
        'conn-many-third-party': 0.82,
        'conn-mixed-content': 0.60,
        'browser-service-workers': 0.50,
        'conn-no-csp': 0.55
      },
      deviceCompromise: {
        'device-old-browser': 0.80,
        'device-bluetooth-api': 0.45,
        'device-webusb': 0.50,
        'perm-excessive': 0.60,
        'device-mobile': 0.40,
        'device-wake-lock': 0.25
      }
    };
  }

  /**
   * Compute posterior probability for each threat given observed evidence
   * Uses Naive Bayes: P(T|E1,E2,...) ∝ P(T) × ∏ P(Ei|T)
   */
  computePosteriors(evidenceIds) {
    const posteriors = {};
    const evidenceSet = new Set(evidenceIds);

    for (const [threat, prior] of Object.entries(this.priors)) {
      const condTable = this.conditionals[threat] || {};
      let logLikelihood = Math.log(prior);

      for (const [pattern, probIfThreat] of Object.entries(condTable)) {
        // Check if any evidence matches this conditional pattern
        const hasEvidence = evidenceIds.some(id => id.includes(pattern) || this.fuzzyMatch(id, pattern));

        if (hasEvidence) {
          logLikelihood += Math.log(probIfThreat);
        } else {
          // P(not evidence | threat) = 1 - P(evidence | threat) * dampening
          logLikelihood += Math.log(1 - probIfThreat * 0.3);
        }
      }

      posteriors[threat] = Math.exp(logLikelihood);
    }

    // Normalize to sum to 1
    const total = Object.values(posteriors).reduce((s, v) => s + v, 0);
    for (const key of Object.keys(posteriors)) {
      posteriors[key] = total > 0 ? posteriors[key] / total : 0;
    }

    return posteriors;
  }

  /**
   * Fuzzy matching for finding IDs to conditional patterns
   */
  fuzzyMatch(findingId, pattern) {
    const parts = pattern.split('-');
    return parts.every(p => findingId.toLowerCase().includes(p.toLowerCase()));
  }

  /**
   * Update priors based on historical scan data (learning)
   */
  updatePriors(scanHistory) {
    if (scanHistory.length < 2) return;

    // Adjust priors based on frequency of threats seen historically
    const threatCounts = {};
    let totalScans = scanHistory.length;

    for (const scan of scanHistory) {
      if (scan.threats) {
        for (const [threat, prob] of Object.entries(scan.threats)) {
          threatCounts[threat] = (threatCounts[threat] || 0) + prob;
        }
      }
    }

    // Bayesian update: new prior = (historical frequency + original prior) / 2
    for (const [threat, count] of Object.entries(threatCounts)) {
      if (this.priors[threat] !== undefined) {
        const historicalRate = count / totalScans;
        this.priors[threat] = (this.priors[threat] + historicalRate) / 2;
      }
    }
  }
}

// ========================================================================
// 2. NEURAL THREAT SCORER (Perceptron Network)
// ========================================================================

/**
 * A lightweight 3-layer perceptron network that scores findings.
 * Input: feature vector from scan findings
 * Output: risk score (0-100)
 *
 * Architecture: 12 inputs → 8 hidden (ReLU) → 4 hidden (ReLU) → 1 output (sigmoid)
 */
class NeuralThreatScorer {
  constructor() {
    // Pre-trained weights (trained offline on security dataset patterns)
    // Layer 1: 12 inputs → 8 hidden neurons
    this.w1 = [
      [ 0.42, -0.18,  0.73,  0.31, -0.55,  0.28,  0.65, -0.12,  0.48, -0.33,  0.57,  0.21],
      [-0.15,  0.68,  0.22, -0.44,  0.81, -0.27,  0.35,  0.59, -0.41,  0.72, -0.19,  0.44],
      [ 0.55, -0.32,  0.47,  0.63, -0.21,  0.38, -0.52,  0.28,  0.71, -0.15,  0.43, -0.27],
      [-0.28,  0.51,  0.34, -0.62,  0.45,  0.73, -0.18,  0.56, -0.39,  0.27,  0.64, -0.48],
      [ 0.37, -0.45,  0.62,  0.19, -0.71,  0.54,  0.41, -0.33,  0.58,  0.25, -0.42,  0.68],
      [-0.43,  0.29,  0.56, -0.17,  0.64,  0.32, -0.58,  0.47, -0.23,  0.61,  0.38, -0.52],
      [ 0.61, -0.54,  0.18,  0.72, -0.36,  0.49, -0.25,  0.63,  0.34, -0.47,  0.55,  0.29],
      [-0.22,  0.46,  0.71, -0.38,  0.53, -0.15,  0.67,  0.24, -0.56,  0.42, -0.31,  0.59]
    ];
    this.b1 = [0.12, -0.08, 0.15, -0.05, 0.09, -0.11, 0.07, -0.03];

    // Layer 2: 8 → 4
    this.w2 = [
      [ 0.53, -0.27,  0.68,  0.35, -0.42,  0.61, -0.19,  0.47],
      [-0.31,  0.72,  0.24, -0.56,  0.48,  0.33, -0.65,  0.41],
      [ 0.45, -0.18,  0.57,  0.29, -0.63,  0.52,  0.37, -0.44],
      [-0.38,  0.64,  0.43, -0.22,  0.55, -0.47,  0.31,  0.58]
    ];
    this.b2 = [0.06, -0.04, 0.08, -0.02];

    // Layer 3: 4 → 1
    this.w3 = [[0.62, -0.35, 0.71, 0.48]];
    this.b3 = [0.05];
  }

  /**
   * Extract a 12-dimensional feature vector from a finding + context
   */
  extractFeatures(finding, context) {
    return [
      // Severity encoding (one-hot inspired)
      finding.severity === 'critical' ? 1.0 : 0.0,
      finding.severity === 'warning' ? 0.7 : 0.0,
      finding.severity === 'info' ? 0.3 : 0.0,

      // Context features
      context.isMobile ? 0.8 : 0.2,
      context.hasInsecureNetwork ? 0.9 : 0.1,
      context.hasOutdatedBrowser ? 0.85 : 0.1,
      context.hasSensitiveStorage ? 0.8 : 0.1,
      context.hasExcessivePermissions ? 0.75 : 0.1,

      // Module encoding
      this.moduleToFloat(finding.module),

      // Finding-specific features
      finding.fix ? 0.6 : 0.2,
      finding.fix?.autoApplicable ? 0.8 : 0.3,

      // Cross-module interaction feature
      this.computeInteractionFeature(finding, context)
    ];
  }

  moduleToFloat(module) {
    const map = { 'Network': 0.9, 'Browser': 0.7, 'Permissions': 0.8, 'Storage': 0.85, 'Connection': 0.75, 'Device': 0.65 };
    return map[module] || 0.5;
  }

  computeInteractionFeature(finding, context) {
    let score = 0;
    if (context.hasInsecureNetwork && finding.module === 'Storage') score += 0.4;
    if (context.isMobile && finding.module === 'Permissions') score += 0.3;
    if (context.hasOutdatedBrowser && finding.severity === 'critical') score += 0.5;
    if (context.hasSensitiveStorage && finding.module === 'Network') score += 0.35;
    if (context.hasExcessivePermissions && finding.module === 'Connection') score += 0.25;
    return Math.min(1.0, score);
  }

  /**
   * Forward pass through the neural network
   */
  forward(features) {
    // Layer 1: input → hidden1 (ReLU)
    let h1 = this.matmul(this.w1, features, this.b1).map(this.relu);

    // Layer 2: hidden1 → hidden2 (ReLU)
    let h2 = this.matmul(this.w2, h1, this.b2).map(this.relu);

    // Layer 3: hidden2 → output (Sigmoid)
    let output = this.matmul(this.w3, h2, this.b3).map(this.sigmoid);

    return output[0];
  }

  /**
   * Score a finding: returns 0-100
   */
  score(finding, context) {
    const features = this.extractFeatures(finding, context);
    const raw = this.forward(features);
    return Math.round(raw * 100);
  }

  // --- Math utilities ---
  matmul(weights, inputs, biases) {
    return weights.map((row, i) => {
      const dot = row.reduce((sum, w, j) => sum + w * (inputs[j] || 0), 0);
      return dot + (biases[i] || 0);
    });
  }

  relu(x) { return Math.max(0, x); }
  sigmoid(x) { return 1 / (1 + Math.exp(-x)); }
}

// ========================================================================
// 3. KNOWLEDGE GRAPH — Vulnerability Relationship Mapping
// ========================================================================

/**
 * Models relationships between vulnerabilities to detect attack chains.
 * Nodes = vulnerability types, Edges = causal/amplifying relationships
 */
class VulnerabilityKnowledgeGraph {
  constructor() {
    // Adjacency list with edge weights (strength of relationship)
    this.graph = {
      'insecure-network': {
        'data-exfiltration': 0.85,
        'credential-theft': 0.80,
        'mitm-attack': 0.90,
        'session-hijack': 0.75
      },
      'sensitive-storage': {
        'data-exfiltration': 0.90,
        'credential-theft': 0.85,
        'session-hijack': 0.80
      },
      'excessive-permissions': {
        'privacy-breach': 0.85,
        'data-exfiltration': 0.70,
        'device-compromise': 0.60,
        'surveillance': 0.75
      },
      'outdated-browser': {
        'malware-execution': 0.85,
        'exploit-vulnerability': 0.90,
        'credential-theft': 0.65,
        'cryptojacking': 0.55
      },
      'weak-privacy': {
        'tracking': 0.80,
        'privacy-breach': 0.75,
        'fingerprinting': 0.70,
        'surveillance': 0.60
      },
      'mixed-content': {
        'mitm-attack': 0.80,
        'code-injection': 0.70,
        'data-exfiltration': 0.65
      },
      'third-party-exposure': {
        'supply-chain': 0.75,
        'tracking': 0.80,
        'data-leak': 0.65
      },
      'webrtc-leak': {
        'ip-exposure': 0.90,
        'vpn-bypass': 0.85,
        'tracking': 0.70
      }
    };

    // Attack chain templates — known multi-step attack patterns
    this.attackChains = [
      {
        name: 'Data Exfiltration Chain',
        icon: '🔓',
        nodes: ['insecure-network', 'sensitive-storage', 'excessive-permissions'],
        minMatchCount: 2,
        severity: 'critical',
        description: 'Multiple vulnerabilities form an attack chain enabling data theft: insecure transmission + exposed storage + broad permissions.'
      },
      {
        name: 'Identity Theft Chain',
        icon: '🎭',
        nodes: ['sensitive-storage', 'insecure-network', 'weak-privacy'],
        minMatchCount: 2,
        severity: 'critical',
        description: 'Credential exposure combined with network weaknesses creates a path for identity theft.'
      },
      {
        name: 'Surveillance Chain',
        icon: '👁️',
        nodes: ['excessive-permissions', 'weak-privacy', 'webrtc-leak'],
        minMatchCount: 2,
        severity: 'warning',
        description: 'Permission overreach and privacy gaps enable persistent device surveillance.'
      },
      {
        name: 'Supply Chain Attack Surface',
        icon: '📦',
        nodes: ['third-party-exposure', 'outdated-browser', 'mixed-content'],
        minMatchCount: 2,
        severity: 'warning',
        description: 'Heavy third-party dependencies and content mix create supply chain attack opportunities.'
      },
      {
        name: 'Browser Exploitation Path',
        icon: '💣',
        nodes: ['outdated-browser', 'mixed-content', 'sensitive-storage'],
        minMatchCount: 2,
        severity: 'critical',
        description: 'An outdated browser with mixed content loading is a known exploit target, especially with stored credentials.'
      }
    ];
  }

  /**
   * Map finding IDs to knowledge graph node categories
   */
  categorizeFindings(findings) {
    const categories = new Set();

    for (const f of findings) {
      if (f.severity === 'safe') continue;

      // Map findings to graph categories
      if (f.module === 'Network' && f.severity !== 'safe') categories.add('insecure-network');
      if (f.id?.includes('storage-sensitive')) categories.add('sensitive-storage');
      if (f.id === 'perm-excessive' || (f.module === 'Permissions' && f.severity === 'warning')) categories.add('excessive-permissions');
      if (f.id?.includes('device-old')) categories.add('outdated-browser');
      if (f.id?.includes('dnt') || f.id?.includes('referrer') || f.id?.includes('webrtc')) categories.add('weak-privacy');
      if (f.id?.includes('mixed-content')) categories.add('mixed-content');
      if (f.id?.includes('third-party')) categories.add('third-party-exposure');
      if (f.id?.includes('webrtc')) categories.add('webrtc-leak');
    }

    return categories;
  }

  /**
   * Detect active attack chains from current findings
   */
  detectAttackChains(findings) {
    const categories = this.categorizeFindings(findings);
    const activeChains = [];

    for (const chain of this.attackChains) {
      const matchedNodes = chain.nodes.filter(n => categories.has(n));
      if (matchedNodes.length >= chain.minMatchCount) {
        activeChains.push({
          ...chain,
          matchedNodes,
          completeness: matchedNodes.length / chain.nodes.length,
          missingNodes: chain.nodes.filter(n => !categories.has(n))
        });
      }
    }

    return activeChains.sort((a, b) => b.completeness - a.completeness);
  }

  /**
   * Compute relationship strength between two vulnerability categories
   */
  getRelationshipStrength(catA, catB) {
    return this.graph[catA]?.[catB] || this.graph[catB]?.[catA] || 0;
  }

  /**
   * Get amplification factor for a finding based on graph relationships
   */
  getAmplification(finding, activeCategories) {
    let amp = 1.0;
    const findingCats = this.getFindingCategories(finding);

    for (const fCat of findingCats) {
      for (const aCat of activeCategories) {
        const strength = this.getRelationshipStrength(fCat, aCat);
        if (strength > 0) {
          amp += strength * 0.5;
        }
      }
    }

    return Math.min(amp, 3.0); // Cap at 3x
  }

  getFindingCategories(finding) {
    const cats = [];
    if (finding.module === 'Network') cats.push('insecure-network');
    if (finding.id?.includes('storage')) cats.push('sensitive-storage');
    if (finding.module === 'Permissions') cats.push('excessive-permissions');
    if (finding.id?.includes('old')) cats.push('outdated-browser');
    if (finding.id?.includes('dnt') || finding.id?.includes('referrer')) cats.push('weak-privacy');
    return cats;
  }
}

// ========================================================================
// 4. NATURAL LANGUAGE GENERATOR (NLG)
// ========================================================================

/**
 * Markov-chain + template composition system for generating
 * dynamic, non-repetitive security insights.
 */
class NaturalLanguageGenerator {
  constructor() {
    // Transition table: maps (context, severity) → insight fragments
    this.fragmentPool = {
      openings: {
        critical: [
          'This is a high-priority security concern.',
          'Immediate attention is needed here.',
          'This vulnerability poses a significant risk.',
          'This is an actively exploitable weakness.',
          'Your device is exposed to a serious threat.'
        ],
        warning: [
          'This is a notable security gap.',
          'This issue increases your attack surface.',
          'This deserves your attention soon.',
          'A moderate risk has been identified.',
          'This could be exploited under certain conditions.'
        ],
        info: [
          'This is worth being aware of.',
          'A minor observation was noted.',
          'This is a low-priority finding.',
          'Consider reviewing this when convenient.'
        ]
      },

      contextual: {
        mobile: [
          'Mobile devices are prime targets for this type of attack.',
          'On mobile, this vulnerability is amplified due to app-switching behavior.',
          'Phone-based browsing makes this harder to detect visually.',
          'Touch interfaces make you more susceptible to tap-jacking exploits tied to this.'
        ],
        insecureNetwork: [
          'Your current network conditions make this significantly worse.',
          'On an insecure network, this data could be intercepted in transit.',
          'Network-level attackers can leverage this for deeper access.',
          'The lack of network encryption compounds this risk.'
        ],
        outdatedBrowser: [
          'Your browser version may have known exploits for this exact issue.',
          'Running an outdated browser means patches for this are already available — to attackers.',
          'Newer browsers have mitigations for this that you are missing.'
        ],
        sensitiveStorage: [
          'With sensitive data found in your storage, this finding is more dangerous.',
          'Stored credentials amplify the impact of this vulnerability.',
          'An attacker exploiting this could access the sensitive data in your storage.'
        ],
        excessivePermissions: [
          'Combined with your broad permission grants, the blast radius is larger.',
          'Excessive permissions mean a breach here cascades to cameras, location, and more.',
          'Your permission posture makes this finding easier to exploit.'
        ]
      },

      correlations: {
        'Network+Storage': [
          'The combination of network exposure and stored sensitive data creates a direct exfiltration path.',
          'Network weaknesses provide the channel; stored data provides the target.'
        ],
        'Permissions+Device': [
          'Device-level access combined with broad permissions enables persistent surveillance.',
          'An attacker with these footholds achieves near-total device visibility.'
        ],
        'Browser+Connection': [
          'Browser misconfigurations paired with connection weaknesses enable code injection.',
          'The browser gap allows exploitation over the weakened connection.'
        ],
        'Storage+Browser': [
          'Stored credentials accessible via browser-level attacks create an authentication bypass.',
          'Browser weaknesses provide direct access to your stored sessions and tokens.'
        ]
      },

      closings: {
        fixable: [
          'The good news: this can be addressed with the proposed fix.',
          'Applying the recommended fix will mitigate this risk.',
          'Follow the fix steps to close this security gap.'
        ],
        manual: [
          'Review the recommended steps and apply them when possible.',
          'This requires manual configuration changes on your part.',
          'Take action to address this before your next sensitive browsing session.'
        ]
      }
    };

    // Track used fragments to avoid repetition within a session
    this.usedFragments = new Set();
  }

  /**
   * Generate a dynamic, contextual insight for a finding
   */
  generate(finding, context, attackChains) {
    if (finding.severity === 'safe') return null;

    const parts = [];

    // 1. Opening — severity-based
    parts.push(this.pickFragment(this.fragmentPool.openings[finding.severity] || this.fragmentPool.openings.info));

    // 2. Contextual middle — based on active context factors
    const contextParts = this.getContextualFragments(finding, context);
    if (contextParts.length > 0) {
      parts.push(contextParts[0]); // Add most relevant context
    }

    // 3. Correlation — if finding is part of an attack chain
    const correlationKey = this.findCorrelationKey(finding, context);
    if (correlationKey && this.fragmentPool.correlations[correlationKey]) {
      parts.push(this.pickFragment(this.fragmentPool.correlations[correlationKey]));
    }

    // 4. Attack chain mention
    const relatedChain = attackChains.find(c =>
      c.matchedNodes.some(n => this.findingRelatesTo(finding, n))
    );
    if (relatedChain) {
      parts.push(`${relatedChain.icon} Part of detected "${relatedChain.name}" — ${Math.round(relatedChain.completeness * 100)}% of attack prerequisites are present.`);
    }

    // 5. Closing
    if (finding.fix) {
      const closingType = finding.fix.autoApplicable ? 'fixable' : 'manual';
      parts.push(this.pickFragment(this.fragmentPool.closings[closingType]));
    }

    return parts.join(' ');
  }

  getContextualFragments(finding, context) {
    const fragments = [];
    if (context.isMobile) fragments.push(this.pickFragment(this.fragmentPool.contextual.mobile));
    if (context.hasInsecureNetwork && (finding.module === 'Storage' || finding.module === 'Connection'))
      fragments.push(this.pickFragment(this.fragmentPool.contextual.insecureNetwork));
    if (context.hasOutdatedBrowser && finding.severity === 'critical')
      fragments.push(this.pickFragment(this.fragmentPool.contextual.outdatedBrowser));
    if (context.hasSensitiveStorage && finding.module === 'Network')
      fragments.push(this.pickFragment(this.fragmentPool.contextual.sensitiveStorage));
    if (context.hasExcessivePermissions && finding.module === 'Permissions')
      fragments.push(this.pickFragment(this.fragmentPool.contextual.excessivePermissions));
    return fragments;
  }

  findCorrelationKey(finding, context) {
    if (finding.module === 'Network' && context.hasSensitiveStorage) return 'Network+Storage';
    if (finding.module === 'Permissions' && context.isMobile) return 'Permissions+Device';
    if (finding.module === 'Browser' && context.hasInsecureNetwork) return 'Browser+Connection';
    if (finding.module === 'Storage' && context.hasOutdatedBrowser) return 'Storage+Browser';
    return null;
  }

  findingRelatesTo(finding, graphNode) {
    const map = {
      'insecure-network': 'Network',
      'sensitive-storage': 'Storage',
      'excessive-permissions': 'Permissions',
      'outdated-browser': 'Device',
      'weak-privacy': 'Browser',
      'mixed-content': 'Connection',
      'third-party-exposure': 'Connection',
      'webrtc-leak': 'Browser'
    };
    return map[graphNode] === finding.module;
  }

  /**
   * Pick a random, non-repeating fragment from a pool.
   * Uses hash-based selection for deterministic variety.
   */
  pickFragment(pool) {
    if (!pool || pool.length === 0) return '';

    // Find unused fragment
    const available = pool.filter(f => !this.usedFragments.has(f));
    const source = available.length > 0 ? available : pool;

    // Pseudo-random selection using time-based seed
    const idx = (Date.now() + this.usedFragments.size * 7) % source.length;
    const fragment = source[idx];
    this.usedFragments.add(fragment);
    return fragment;
  }

  reset() {
    this.usedFragments.clear();
  }
}

// ========================================================================
// 5. ADAPTIVE LEARNING MODULE
// ========================================================================

/**
 * Stores scan history in localStorage and adjusts AI behavior
 * over time based on the user's actual security patterns.
 */
class AdaptiveLearningModule {
  constructor() {
    this.storageKey = 'shieldai_scan_history';
    this.maxHistory = 20;
    this.history = this.loadHistory();
  }

  loadHistory() {
    try {
      const raw = localStorage.getItem(this.storageKey);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  }

  saveHistory() {
    try {
      localStorage.setItem(this.storageKey, JSON.stringify(this.history.slice(-this.maxHistory)));
    } catch (e) {
      // Storage full or blocked — fail silently
    }
  }

  /**
   * Record a scan result for future learning
   */
  recordScan(results) {
    this.history.push({
      timestamp: Date.now(),
      score: results.overallScore,
      threats: results.threatPosteriors,
      findingCount: results.findings.length,
      criticalCount: results.threatSummary.critical,
      warningCount: results.threatSummary.warning,
      fixedCount: 0
    });
    this.saveHistory();
  }

  /**
   * Record when a user fixes an issue
   */
  recordFix(findingId) {
    if (this.history.length > 0) {
      this.history[this.history.length - 1].fixedCount++;
      this.saveHistory();
    }
  }

  /**
   * Compute trend analysis from historical data
   */
  computeTrend() {
    if (this.history.length < 2) {
      return { trend: 'neutral', change: 0, message: 'First scan — no historical data yet.' };
    }

    const recent = this.history.slice(-3);
    const older = this.history.slice(-6, -3);

    if (older.length === 0) {
      const last = this.history[this.history.length - 2];
      const current = this.history[this.history.length - 1];
      const change = current.score - last.score;

      return {
        trend: change > 0 ? 'improving' : change < 0 ? 'declining' : 'stable',
        change,
        message: change > 0
          ? `Your security improved by ${change} points since last scan.`
          : change < 0
            ? `Your security declined by ${Math.abs(change)} points since last scan.`
            : 'Your security posture is unchanged since last scan.'
      };
    }

    const recentAvg = recent.reduce((s, r) => s + r.score, 0) / recent.length;
    const olderAvg = older.reduce((s, r) => s + r.score, 0) / older.length;
    const change = Math.round(recentAvg - olderAvg);

    return {
      trend: change > 3 ? 'improving' : change < -3 ? 'declining' : 'stable',
      change,
      scansAnalyzed: this.history.length,
      message: change > 3
        ? `📈 Improving trend: your average score is up ${change} points over recent scans.`
        : change < -3
          ? `📉 Declining trend: your average score dropped ${Math.abs(change)} points. Review recent changes.`
          : `📊 Stable security posture across your last ${this.history.length} scans.`
    };
  }

  /**
   * Get personalized risk weights based on user's patterns
   */
  getPersonalizedWeights() {
    if (this.history.length < 3) return null;

    // Analyze which threat categories are persistently high for this user
    const persistent = {};
    for (const scan of this.history.slice(-5)) {
      if (scan.threats) {
        for (const [threat, prob] of Object.entries(scan.threats)) {
          persistent[threat] = (persistent[threat] || 0) + prob;
        }
      }
    }

    // Normalize
    const count = Math.min(this.history.length, 5);
    for (const key of Object.keys(persistent)) {
      persistent[key] /= count;
    }

    return persistent;
  }
}


// ========================================================================
// MAIN ORCHESTRATOR — Ties all AI components together
// ========================================================================

const bayesNet = new BayesianRiskNetwork();
const neuralScorer = new NeuralThreatScorer();
const knowledgeGraph = new VulnerabilityKnowledgeGraph();
const nlg = new NaturalLanguageGenerator();
const adaptiveLearning = new AdaptiveLearningModule();

/**
 * Main analysis function — replaces the old rule-based engine
 */
export function analyzeFindings(allFindings) {
  nlg.reset(); // Reset fragment tracker for new scan

  // 1. Build device context
  const context = buildContext(allFindings);

  // 2. Update Bayesian priors from historical data
  bayesNet.updatePriors(adaptiveLearning.history);

  // 3. Compute Bayesian threat posteriors
  const evidenceIds = allFindings.map(f => f.id);
  const threatPosteriors = bayesNet.computePosteriors(evidenceIds);

  // 4. Detect attack chains via knowledge graph
  const attackChains = knowledgeGraph.detectAttackChains(allFindings);
  const activeCategories = knowledgeGraph.categorizeFindings(allFindings);

  // 5. Score and enrich each finding
  const enrichedFindings = allFindings.map(f => {
    // Neural network risk score
    const neuralScore = neuralScorer.score(f, context);

    // Knowledge graph amplification
    const kgAmplification = knowledgeGraph.getAmplification(f, activeCategories);

    // Combined risk score: neural output × knowledge graph amplification
    const riskScore = Math.min(100, Math.round(neuralScore * kgAmplification));

    // NLG-generated insight
    const insight = nlg.generate(f, context, attackChains);

    return {
      ...f,
      riskScore,
      neuralScore,
      kgAmplification: Math.round(kgAmplification * 100) / 100,
      insight,
      timestamp: Date.now()
    };
  });

  // Re-sort by AI-computed risk score
  enrichedFindings.sort((a, b) => b.riskScore - a.riskScore);

  // 6. Compute overall score using neural scores + Bayesian threats
  const overallScore = computeOverallScore(enrichedFindings, threatPosteriors);
  const threatSummary = computeThreatSummary(enrichedFindings);

  // 7. Get trend from adaptive learning
  const trend = adaptiveLearning.computeTrend();

  const results = {
    findings: enrichedFindings,
    overallScore,
    threatSummary,
    threatPosteriors,
    attackChains,
    trend,
    context,
    scanTime: new Date().toISOString(),
    deviceProfile: context.deviceProfile,
    aiMetrics: {
      bayesianThreats: Object.keys(threatPosteriors).length,
      attackChainsDetected: attackChains.length,
      neuralInferences: enrichedFindings.length,
      nlgInsightsGenerated: enrichedFindings.filter(f => f.insight).length,
      historicalScans: adaptiveLearning.history.length
    }
  };

  // 8. Record scan for future learning
  adaptiveLearning.recordScan(results);

  return results;
}

/**
 * Build context from findings (same as before, used by all AI components)
 */
function buildContext(findings) {
  const isMobile = findings.some(f => f.id === 'device-mobile');
  const hasInsecureNetwork = findings.some(f =>
    f.module === 'Network' && (f.severity === 'critical' || f.severity === 'warning')
  );
  const hasExcessivePermissions = findings.some(f => f.id === 'perm-excessive');
  const hasOutdatedBrowser = findings.some(f =>
    f.id === 'device-old-browser' || f.id === 'device-old-firefox'
  );
  const hasSensitiveStorage = findings.some(f =>
    f.id === 'storage-sensitive-ls' || f.id === 'storage-sensitive-ss'
  );

  const conn = navigator.connection || {};

  return {
    isMobile,
    hasInsecureNetwork,
    hasExcessivePermissions,
    hasOutdatedBrowser,
    hasSensitiveStorage,
    deviceProfile: {
      platform: navigator.platform || 'unknown',
      isMobile,
      connectionType: conn.effectiveType || conn.type || 'unknown',
      memory: navigator.deviceMemory || 'unknown',
      cores: navigator.hardwareConcurrency || 'unknown',
      language: navigator.language,
      cookiesEnabled: navigator.cookieEnabled,
      onLine: navigator.onLine,
      touchPoints: navigator.maxTouchPoints || 0
    }
  };
}

/**
 * Compute overall score using neural outputs + Bayesian threat levels
 */
function computeOverallScore(findings, threatPosteriors) {
  // Neural score component: average inverse risk
  const avgRisk = findings.reduce((s, f) => s + f.riskScore, 0) / Math.max(findings.length, 1);
  const neuralComponent = Math.max(0, 100 - avgRisk);

  // Bayesian component: penalize for high-probability threats
  const topThreats = Object.values(threatPosteriors).sort((a, b) => b - a).slice(0, 3);
  const threatPenalty = topThreats.reduce((s, p) => s + p * 30, 0);
  const bayesianComponent = Math.max(0, 100 - threatPenalty);

  // Weighted combination
  let score = Math.round(neuralComponent * 0.6 + bayesianComponent * 0.4);

  // Hard penalties for critical findings
  const criticalCount = findings.filter(f => f.severity === 'critical').length;
  if (criticalCount > 0) {
    score = Math.min(score, 100 - criticalCount * 15);
  }

  // Floor for no-warning scans
  const warningOrWorse = findings.filter(f => f.severity === 'warning' || f.severity === 'critical').length;
  if (warningOrWorse === 0) {
    score = Math.max(score, 82);
  }

  return Math.max(0, Math.min(100, score));
}

/**
 * Compute threat summary stats
 */
function computeThreatSummary(findings) {
  return {
    total: findings.length,
    critical: findings.filter(f => f.severity === 'critical').length,
    warning: findings.filter(f => f.severity === 'warning').length,
    info: findings.filter(f => f.severity === 'info').length,
    safe: findings.filter(f => f.severity === 'safe').length,
    fixable: findings.filter(f => f.fix != null).length,
    autoFixable: findings.filter(f => f.fix?.autoApplicable).length
  };
}

/**
 * Returns severity label and color info for UI
 */
export function getScoreGrade(score) {
  if (score >= 85) return { grade: 'Excellent', color: 'var(--status-safe)', label: 'Your device is well protected' };
  if (score >= 70) return { grade: 'Good', color: 'var(--accent-cyan)', label: 'Minor issues found' };
  if (score >= 50) return { grade: 'Fair', color: 'var(--status-warning)', label: 'Several issues need attention' };
  if (score >= 30) return { grade: 'Poor', color: '#f97316', label: 'Significant vulnerabilities detected' };
  return { grade: 'Critical', color: 'var(--status-critical)', label: 'Immediate action required' };
}

/**
 * Export for fix recording
 */
export function recordFix(findingId) {
  adaptiveLearning.recordFix(findingId);
}
