import {
  analyzeDraftOffline,
  applyStageAOffline,
  evaluateShipGateOffline,
  redactSecretsInText,
  scanScopeAndSecrets,
} from './engine/engine-core.js';

const STATIC_ENGINE_INFO = {
  provider: 'none',
  model: '',
  baseUrl: '',
  hasApiKey: false,
  isLocal: true,
  privacyLabel: '100% Local (In-Browser)',
  staticMode: true,
};

let bundlePromise = null;

function loadRulesBundle() {
  if (!bundlePromise) {
    const bundleUrl = new URL('./rules-bundle.json', import.meta.url);
    bundlePromise = fetch(bundleUrl)
      .then((res) => {
        if (!res.ok) {
          throw new Error('Failed to load bundled rules (HTTP ' + res.status + ')');
        }
        return res.json();
      })
      .catch((err) => {
        bundlePromise = null;
        throw err;
      });
  }
  return bundlePromise;
}

const UNIFIED_DIFF_RE = /^diff --git |^---\s+\S+\r?\n\+\+\+\s+\S+/m;

function resolveDiffAndGroundTruth(profile, diff, groundTruth) {
  if (diff && String(diff).trim()) {
    return { diff, groundTruth };
  }
  if (profile === 'pr' && groundTruth && UNIFIED_DIFF_RE.test(groundTruth)) {
    return { diff: groundTruth, groundTruth };
  }
  return { diff, groundTruth };
}

export function createStaticApi() {
  return {
    async getSettings() {
      return STATIC_ENGINE_INFO;
    },

    async analyze(payload) {
      const bundle = await loadRulesBundle();
      const profile = payload.profile ?? 'finding';
      const resolved = resolveDiffAndGroundTruth(profile, payload.diff, payload.groundTruth);
      const analysis = analyzeDraftOffline(payload.text ?? '', bundle, {
        profile,
        mode: payload.mode ?? 'default',
        diff: resolved.diff,
        groundTruth: resolved.groundTruth,
        scope: payload.scope,
        policy: payload.policy,
        dismissedStageA: payload.dismissedStageA ?? [],
      });
      return { ...analysis, engineInfo: STATIC_ENGINE_INFO };
    },

    async redactSecrets(payload) {
      const text = payload.text ?? '';
      const findings = scanScopeAndSecrets(text, {
        profile: payload.profile ?? 'finding',
        scope: payload.scope,
      });
      return redactSecretsInText(text, findings, payload.onlyId);
    },

    async applyStageA(payload) {
      const bundle = await loadRulesBundle();
      return applyStageAOffline(payload.text ?? '', bundle, {
        profile: payload.profile ?? 'finding',
        dismissedStageA: payload.dismissedStageA ?? [],
        onlyMatch: payload.onlyMatch,
      });
    },

    async gate(payload) {
      const bundle = await loadRulesBundle();
      const profile = payload.analysis?.profile ?? 'finding';
      const resolved = resolveDiffAndGroundTruth(profile, payload.diff, payload.groundTruth);
      return evaluateShipGateOffline(
        payload.text ?? '',
        payload.analysis,
        payload.resolutions ?? [],
        bundle,
        {
          initialTellsCount: payload.initialTellsCount,
          initialBloatCount: payload.initialBloatCount,
          dismissedStageA: payload.dismissedStageA ?? [],
          diff: resolved.diff,
          groundTruth: resolved.groundTruth,
          scope: payload.scope,
          policy: payload.policy,
          manualText: payload.manualText,
        },
      );
    },
  };
}
