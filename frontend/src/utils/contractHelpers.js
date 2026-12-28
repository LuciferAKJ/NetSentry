/**
 * Pure runtime-contract helpers shared between React dashboard pages and
 * lightweight Node unit tests.
 */

export function extractPeriodicSizeContext(evidence, initialEvidence = null) {
  const candidate = evidence?.periodic_size_context;
  if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
    return candidate;
  }
  const fallback = initialEvidence?.periodic_size_context;
  if (fallback && typeof fallback === "object" && !Array.isArray(fallback)) {
    return fallback;
  }
  return null;
}

export function describeMlDetectorStatus(ml) {
  if (!ml || typeof ml !== "object") {
    return {
      cardValue: "Unavailable",
      pillOk: false,
      pillText: "Unavailable",
      pillNeutral: false,
      pillWarn: true,
      summaryText: "Unavailable",
    };
  }
  if (ml.model_loaded) {
    return {
      cardValue: "Loaded",
      pillOk: true,
      pillText: "Available",
      pillNeutral: false,
      pillWarn: false,
      summaryText: `Loaded (${ml.model_name || "ML"})`,
    };
  }
  if (ml.configured) {
    return {
      cardValue: "Unavailable",
      pillOk: false,
      pillText: "Unavailable",
      pillNeutral: false,
      pillWarn: true,
      summaryText: "Unavailable (not loaded)",
    };
  }
  return {
    cardValue: "Disabled by Default",
    pillOk: false,
    pillText: "Disabled by Default",
    pillNeutral: true,
    pillWarn: false,
    summaryText: "Disabled by default",
  };
}

export function describeMetadataRecorderStatus(metadataRec) {
  if (!metadataRec || typeof metadataRec !== "object") {
    return {
      pillOk: false,
      pillText: "Unavailable",
      pillNeutral: false,
      pillWarn: true,
      stateText: "—",
    };
  }
  if (!metadataRec.enabled) {
    return {
      pillOk: false,
      pillText: "Disabled by Default",
      pillNeutral: true,
      pillWarn: false,
      stateText: metadataRec.state || "disabled",
    };
  }
  const state = String(metadataRec.state || "enabled");
  const isFailed = state === "failed" || Boolean(metadataRec.last_error);
  return {
    pillOk: !isFailed,
    pillText: state,
    pillNeutral: false,
    pillWarn: isFailed,
    stateText: state,
  };
}
