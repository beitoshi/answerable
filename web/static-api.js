import {
  analyzeDraftOffline,
  applyStageAOffline,
  evaluateShipGateOffline,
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

export function createStaticApi() {
  return {
    async getSettings() {
      return STATIC_ENGINE_INFO;
    },

    async analyze(payload) {
      const bundle = await loadRulesBundle();
      const analysis = analyzeDraftOffline(payload.text ?? '', bundle, {
        profile: payload.profile ?? 'finding',
        mode: payload.mode ?? 'default',
        groundTruth: payload.groundTruth,
        dismissedStageA: payload.dismissedStageA ?? [],
      });
      return { ...analysis, engineInfo: STATIC_ENGINE_INFO };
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
      return evaluateShipGateOffline(
        payload.text ?? '',
        payload.analysis,
        payload.resolutions ?? [],
        bundle,
        {
          initialTellsCount: payload.initialTellsCount,
          initialBloatCount: payload.initialBloatCount,
          dismissedStageA: payload.dismissedStageA ?? [],
        },
      );
    },
  };
}
