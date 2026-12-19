import { useState, type FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import { fetchProviderModels } from "../api/client";
import {
  initialLimits,
  THINKING_LEVEL_OPTIONS,
  type ModelConfig,
  type ProviderName,
  type ProviderStatus,
  type ThinkingLevel,
} from "../api/types";

interface ModelSettingsModalProps {
  config: ModelConfig;
  providerStatus: ProviderStatus | null;
  onSave: (next: ModelConfig) => void;
  onClose: () => void;
}

const MODEL_PRESETS: Record<ProviderName, string[]> = {
  gemini: ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash", "gemini-3-flash-preview"],
  openai: ["gpt-4o", "gpt-4o-mini", "o3-mini"],
  anthropic: ["claude-sonnet-4-5", "claude-opus-4-1", "claude-3-5-haiku-latest"],
  openai_compatible: ["qwen2.5-coder", "llama3.3"],
};

const CUSTOM_OPTION = "__custom__";

export function ModelSettingsModal({
  config,
  providerStatus,
  onSave,
  onClose,
}: ModelSettingsModalProps) {
  const [provider, setProvider] = useState<ProviderName>(config.provider);
  const [fetchedModels, setFetchedModels] = useState<string[] | null>(null);
  const initialOptions = MODEL_PRESETS[config.provider];
  const [selectedPreset, setSelectedPreset] = useState<string>(
    initialOptions.includes(config.model) ? config.model : CUSTOM_OPTION,
  );
  const [customModel, setCustomModel] = useState<string>(
    initialOptions.includes(config.model) ? "" : config.model,
  );
  const [apiKey, setApiKey] = useState(config.apiKey);
  const [baseUrl, setBaseUrl] = useState(config.baseUrl);
  const [limits, setLimits] = useState(config.limits ?? initialLimits(config.provider));
  const [maxSteps, setMaxSteps] = useState<number>(config.maxSteps ?? 50);
  const [thinkingLevel, setThinkingLevel] = useState<ThinkingLevel>(
    config.thinkingLevel ?? "default",
  );
  const [fetching, setFetching] = useState(false);
  const [fetchInfo, setFetchInfo] = useState<string | null>(null);
  const [fetchError, setFetchError] = useState<string | null>(null);

  const activeOptions = fetchedModels ?? MODEL_PRESETS[provider];

  function handleProviderChange(nextProvider: ProviderName) {
    setProvider(nextProvider);
    setLimits(initialLimits(nextProvider));
    setApiKey("");
    setBaseUrl("");
    setFetchedModels(null);
    setFetchInfo(null);
    setFetchError(null);
    setSelectedPreset(MODEL_PRESETS[nextProvider][0]);
    setCustomModel("");
  }

  async function handleFetchModels() {
    setFetching(true);
    setFetchError(null);
    setFetchInfo(null);
    try {
      const models = await fetchProviderModels(provider, apiKey, baseUrl);
      if (models.length === 0) {
        setFetchError("Provider returned 0 models.");
        return;
      }
      setFetchedModels(models);
      const currentModel = selectedPreset === CUSTOM_OPTION ? customModel.trim() : selectedPreset;
      if (currentModel && models.includes(currentModel)) {
        setSelectedPreset(currentModel);
      } else {
        setSelectedPreset(models[0]);
      }
      setFetchInfo(`Loaded ${models.length} model(s) from ${provider}.`);
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : "Failed to fetch models");
    } finally {
      setFetching(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const resolvedModel =
      selectedPreset === CUSTOM_OPTION ? customModel.trim() || activeOptions[0] : selectedPreset;
    onSave({
      provider,
      model: resolvedModel,
      apiKey: apiKey.trim(),
      baseUrl: baseUrl.trim(),
      maxSteps,
      limits,
      thinkingLevel,
    });
    onClose();
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <span className="panel-title">Model &amp; API Key Settings</span>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          Keys entered here stay in browser sessionStorage for this tab only. Leave blank to use
          keys configured in <span className="mono">.env</span>.
        </p>
        {providerStatus && (
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 10 }}>
            {(["openai", "anthropic", "gemini"] as const).map((name) => (
              <span
                key={name}
                className={`badge ${
                  providerStatus.providers[name] ? "badge-verified" : "badge-unverified"
                }`}
              >
                {name}: {providerStatus.providers[name] ? ".env ready" : "not set"}
              </span>
            ))}
          </div>
        )}
        {fetchError && <div className="error-banner">{fetchError}</div>}
        <form onSubmit={handleSubmit}>
          <div className="form-field">
            <label htmlFor="model-provider">Provider</label>
            <select
              id="model-provider"
              className="select"
              value={provider}
              onChange={(e) => handleProviderChange(e.target.value as ProviderName)}
            >
              <option value="openai">OpenAI</option>
              <option value="anthropic">Anthropic</option>
              <option value="gemini">Gemini (Google AI)</option>
              <option value="openai_compatible">OpenAI-Compatible Endpoint</option>
            </select>
          </div>
          <div className="form-field">
            <label htmlFor="model-preset">Model</label>
            <div style={{ display: "flex", gap: 6 }}>
              <select
                id="model-preset"
                className="select mono"
                style={{ flex: 1 }}
                value={selectedPreset}
                onChange={(e) => setSelectedPreset(e.target.value)}
              >
                {activeOptions.map((modelId) => (
                  <option key={modelId} value={modelId}>
                    {modelId}
                  </option>
                ))}
                <option value={CUSTOM_OPTION}>Custom model ID...</option>
              </select>
              <button
                type="button"
                className="btn"
                disabled={fetching}
                onClick={() => void handleFetchModels()}
              >
                <RefreshCw size={13} />
                <span>{fetching ? "Fetching..." : "Fetch Models"}</span>
              </button>
            </div>
            {fetchInfo && (
              <div className="muted mono" style={{ fontSize: 11, marginTop: 4 }}>
                {fetchInfo}
              </div>
            )}
          </div>
          {selectedPreset === CUSTOM_OPTION && (
            <div className="form-field">
              <label htmlFor="model-custom-name">Custom Model ID</label>
              <input
                id="model-custom-name"
                className="input mono"
                placeholder="Enter exact model ID"
                value={customModel}
                onChange={(e) => setCustomModel(e.target.value)}
              />
            </div>
          )}
          <div className="form-field">
            <label htmlFor="model-api-key">API Key (session only)</label>
            <input
              id="model-api-key"
              type="password"
              className="input mono"
              placeholder="sk-... or leave blank for server env"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
          {provider === "openai_compatible" && (
            <div className="form-field">
              <label htmlFor="model-base-url">Base URL</label>
              <input
                id="model-base-url"
                className="input mono"
                placeholder="http://localhost:11434/v1"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </div>
          )}
          <div className="form-field">
            <label htmlFor="model-thinking-level">Thinking Level</label>
            <select
              id="model-thinking-level"
              className="select"
              value={thinkingLevel}
              onChange={(e) => setThinkingLevel(e.target.value as ThinkingLevel)}
            >
              {THINKING_LEVEL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
              Maps to reasoning_effort (Gemini/OpenAI) or thinking budget_tokens (Anthropic).
            </div>
          </div>
          <div className="form-field">
            <label htmlFor="model-max-steps">Max Agent Steps per Turn</label>
            <select
              id="model-max-steps"
              className="select mono"
              value={maxSteps}
              onChange={(e) => setMaxSteps(Number(e.target.value))}
            >
              <option value={25}>25 steps</option>
              <option value={50}>50 steps (default)</option>
              <option value={100}>100 steps</option>
              <option value={200}>200 steps</option>
            </select>
          </div>
          <details className="limits">
            <summary>Rate limits &amp; investigation budgets</summary>
            <p className="muted">
              Set quotas to match your provider. The Gemini starting value is a local estimate. Zero
              disables a quota or run budget. Token counts are estimates. Retries count as requests.
            </p>
            <div className="split-grid">
              {Object.entries({
                rpm: "Requests / minute",
                tpm: "Input tokens / minute",
                daily: "Requests / 24 hours",
                utilization: "Quota target (%)",
                requests: "Requests / run",
                tokens: "Tokens / run",
                retries: "Retries per request",
                wait_seconds: "Max wait (seconds)",
              }).map(([field, label]) => {
                const key = field as keyof typeof limits;
                return (
                  <label className="form-field" key={key}>
                    {label}
                    <input
                      className="input mono"
                      type="number"
                      min={key === "utilization" ? 1 : 0}
                      max={
                        key === "utilization"
                          ? 100
                          : key === "retries"
                            ? 10
                            : key === "wait_seconds"
                              ? 3600
                              : undefined
                      }
                      value={limits[key]}
                      onChange={(e) => setLimits({ ...limits, [key]: Number(e.target.value) })}
                    />
                  </label>
                );
              })}
            </div>
          </details>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Save Settings
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
