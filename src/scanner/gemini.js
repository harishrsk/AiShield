/**
 * Google Gemini API Integration
 * Handles API key management and LLM-powered security analysis
 */

const STORAGE_KEY = 'shieldai_gemini_key';
const GEMINI_API_URL = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent';

/**
 * Get stored API key
 */
export function getApiKey() {
  try {
    return localStorage.getItem(STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

/**
 * Save API key
 */
export function saveApiKey(key) {
  try {
    localStorage.setItem(STORAGE_KEY, key.trim());
  } catch (e) {
    console.error('Failed to save API key:', e);
  }
}

/**
 * Clear API key
 */
export function clearApiKey() {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {}
}

/**
 * Check if API key is configured
 */
export function hasApiKey() {
  return getApiKey().length > 0;
}

/**
 * Validate API key by making a small test request
 */
export async function validateApiKey(key) {
  try {
    const res = await fetch(`${GEMINI_API_URL}?key=${key}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: 'Say "ok" in one word.' }] }],
        generationConfig: { maxOutputTokens: 5 }
      })
    });

    if (res.ok) return { valid: true };

    const err = await res.json().catch(() => null);
    const msg = err?.error?.message || `HTTP ${res.status}`;
    return { valid: false, error: msg };
  } catch (e) {
    return { valid: false, error: e.message };
  }
}

/**
 * Send scan findings to Gemini for AI analysis
 */
export async function analyzeWithGemini(findings, context, existingAnalysis) {
  const apiKey = getApiKey();
  if (!apiKey) return null;

  const prompt = buildSecurityPrompt(findings, context, existingAnalysis);

  try {
    const res = await fetch(`${GEMINI_API_URL}?key=${apiKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: {
          maxOutputTokens: 2048,
          temperature: 0.7,
          topP: 0.9
        },
        safetySettings: [
          { category: 'HARM_CATEGORY_HARASSMENT', threshold: 'BLOCK_NONE' },
          { category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_NONE' },
          { category: 'HARM_CATEGORY_SEXUALLY_EXPLICIT', threshold: 'BLOCK_NONE' },
          { category: 'HARM_CATEGORY_DANGEROUS_CONTENT', threshold: 'BLOCK_NONE' }
        ]
      })
    });

    if (!res.ok) {
      const err = await res.json().catch(() => null);
      console.error('Gemini API error:', err);
      return null;
    }

    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!text) return null;

    return parseGeminiResponse(text);
  } catch (e) {
    console.error('Gemini analysis failed:', e);
    return null;
  }
}

/**
 * Build the security analysis prompt for Gemini
 */
function buildSecurityPrompt(findings, context, existingAnalysis) {
  const deviceInfo = context.deviceProfile;
  const nonSafeFindings = findings.filter(f => f.severity !== 'safe');
  const safeFindings = findings.filter(f => f.severity === 'safe');

  const findingsSummary = nonSafeFindings.map(f =>
    `- [${f.severity.toUpperCase()}] ${f.title} (${f.module}): ${f.description}`
  ).join('\n');

  const safeList = safeFindings.map(f => `- ${f.title}`).join('\n');

  const attackChainInfo = existingAnalysis?.attackChains?.length > 0
    ? `\n\nDetected Attack Chains:\n${existingAnalysis.attackChains.map(c =>
        `- ${c.name} (${Math.round(c.completeness * 100)}% complete): ${c.matchedNodes.join(' → ')}`
      ).join('\n')}`
    : '';

  const bayesianInfo = existingAnalysis?.threatPosteriors
    ? `\n\nBayesian Threat Probabilities:\n${Object.entries(existingAnalysis.threatPosteriors)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([t, p]) => `- ${t}: ${Math.round(p * 100)}%`)
        .join('\n')}`
    : '';

  return `You are ShieldAI, an expert mobile/browser security analyst. A live security scan just completed on a user's device. Analyze the findings and provide actionable, personalized security advice.

DEVICE PROFILE:
- Platform: ${deviceInfo.platform}
- Mobile: ${deviceInfo.isMobile ? 'Yes' : 'No'}
- Connection: ${deviceInfo.connectionType}
- Memory: ${deviceInfo.memory} GB
- CPU Cores: ${deviceInfo.cores}
- Online: ${deviceInfo.onLine}
- Cookies Enabled: ${deviceInfo.cookiesEnabled}
- Touch Points: ${deviceInfo.touchPoints}

SECURITY FINDINGS (${nonSafeFindings.length} issues found):
${findingsSummary}

SECURE AREAS (${safeFindings.length}):
${safeList}
${attackChainInfo}
${bayesianInfo}

Respond in EXACTLY this JSON format (no markdown, no code fences, just raw JSON):
{
  "overallAssessment": "2-3 sentence summary of the device's security posture, written as a security expert speaking to the user",
  "criticalAction": "The single most important action the user should take RIGHT NOW, or null if no critical issues",
  "findingInsights": {
    "<finding_id>": "A personalized, context-aware insight for this specific finding. Mention how it relates to other findings or the user's device context. 1-2 sentences max."
  },
  "attackNarrative": "If attack chains were detected, write a brief narrative explaining how an attacker could chain these vulnerabilities together. Otherwise null.",
  "personalizedTips": ["3-5 actionable security tips personalized to THIS specific device and its findings"]
}

IMPORTANT RULES:
- Be specific and technical, not generic
- Reference the actual findings by name when explaining relationships
- Personalize tips to the device platform and connection type
- If on mobile, give mobile-specific advice
- Keep insights concise but insightful — quality over quantity
- findingInsights keys MUST match the exact finding IDs from the scan`;
}

/**
 * Parse Gemini's JSON response
 */
function parseGeminiResponse(text) {
  try {
    // Strip markdown code fences if present
    let cleaned = text.trim();
    if (cleaned.startsWith('```')) {
      cleaned = cleaned.replace(/^```(?:json)?\n?/, '').replace(/\n?```$/, '');
    }
    return JSON.parse(cleaned);
  } catch (e) {
    console.error('Failed to parse Gemini response:', e, text);
    // Try to extract JSON from the text
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      try {
        return JSON.parse(jsonMatch[0]);
      } catch {}
    }
    return null;
  }
}
