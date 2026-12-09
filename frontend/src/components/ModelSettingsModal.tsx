import { useState, type FormEvent } from "react";
import type { ModelConfig, ProviderName } from "../api/types";

interface ModelSettingsModalProps {
  config: ModelConfig;
  onSave: (next: ModelConfig) => void;
  onClose: () => void;
}

const DEFAULT_MODELS: Record<ProviderName, string> = {
  openai: "gpt-4o",
  anthropic: "claude-sonnet-4-5",
  gemini: "gemini-2.5-pro",
  openai_compatible: "qwen2.5-coder",
};

export function ModelSettingsModal({ config, onSave, onClose }: ModelSettingsModalProps) {
  const [provider, setProvider] = useState<ProviderName>(config.provider);
  const [model, setModel] = useState(config.model);
  const [apiKey, setApiKey] = useState(config.apiKey);
  const [baseUrl, setBaseUrl] = useState(config.baseUrl);

  function handleProviderChange(nextProvider: ProviderName) {
    setProvider(nextProvider);
    setModel(DEFAULT_MODELS[nextProvider]);
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSave({
      provider,
      model: model.trim() || DEFAULT_MODELS[provider],
      apiKey: apiKey.trim(),
      baseUrl: baseUrl.trim(),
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
          API keys stay in browser sessionStorage for this tab only and are never persisted by
          the backend. Leave blank to fall back to backend environment variables.
        </p>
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
            <label htmlFor="model-name">Model ID</label>
            <input
              id="model-name"
              className="input mono"
              value={model}
              onChange={(e) => setModel(e.target.value)}
            />
          </div>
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
