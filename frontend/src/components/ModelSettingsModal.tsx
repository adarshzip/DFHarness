import { useState, type FormEvent } from "react";
import { SetupDialog } from "./SetupDialog";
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

const names: Record<ProviderName, string> = {
  openai: "OpenAI",
  anthropic: "Anthropic",
  gemini: "Gemini",
  openai_compatible: "OpenAI-compatible endpoint",
};
const fields = {
  rpm: "Requests per minute",
  tpm: "Input tokens per minute",
  daily: "Requests per 24 hours",
  utilization: "Quota target (%)",
  requests: "Requests per run",
  tokens: "Tokens per run",
  request_bytes: "Bytes per request",
  retries: "Retries per request",
  wait_seconds: "Max wait per step (seconds)",
};
type Field = keyof typeof fields;
function endpointError(value: string) {
  try {
    const url = new URL(value);
    if ((url.protocol === "http:" || url.protocol === "https:") && !url.username && !url.password)
      return "";
  } catch {
    /* Invalid or incomplete endpoint. */
  }
  return "Enter an HTTP or HTTPS endpoint without embedded credentials.";
}
export function ModelSettingsModal({
  config,
  providerStatus,
  onSave,
  onClose,
}: ModelSettingsModalProps) {
  const [draft, setDraft] = useState(config);
  const [others, setOthers] = useState<Partial<Record<ProviderName, ModelConfig>>>({});
  const [showLimits, setShowLimits] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [models, setModels] = useState<string[]>();
  const [error, setError] = useState("");
  const { provider, model, baseUrl, apiKey } = draft;
  const limits = { ...initialLimits(provider), ...draft.limits };
  const custom = provider === "openai_compatible";
  const endpoint = custom ? baseUrl.trim() : "";
  const invalid = custom ? endpointError(endpoint) : "";
  const configured = custom ? false : providerStatus?.providers[provider];
  function clearList() {
    setModels(undefined);
    setError("");
  }
  function changeProvider(next: ProviderName) {
    setOthers({ ...others, [provider]: draft });
    setDraft(
      others[next] ?? {
        provider: next,
        model:
          next === providerStatus?.default_provider
            ? providerStatus.default_model
            : MODEL_PRESETS[next][0],
        apiKey: "",
        baseUrl: "",
        thinkingLevel: "default",
        maxSteps: draft.maxSteps,
      }
    );
    clearList();
  }
  async function fetchList() {
    setFetching(true);
    clearList();
    try {
      const result = await fetchProviderModels(provider, apiKey, endpoint);
      if (result.length) setModels(result);
      else setError("No models returned. You can still enter a model ID.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to load models");
    } finally {
      setFetching(false);
    }
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    if (invalid || !model.trim() || fetching) return;
    onSave({ ...draft, limits, model: model.trim(), apiKey: apiKey.trim(), baseUrl: endpoint });
    onClose();
  }
  function limit(key: Field) {
    const quota = key === "rpm" || key === "tpm" || key === "daily";
    const target = Math.max(1, Math.floor((limits[key] * limits.utilization) / 100));
    return (
      <label key={key}>
        {fields[key]}
        <input
          type="number"
          required
          min={key === "utilization" ? 1 : 0}
          max={
            key === "utilization"
              ? 100
              : key === "retries"
                ? 10
                : key === "wait_seconds"
                  ? 3600
                  : Number.MAX_SAFE_INTEGER
          }
          className="input"
          value={Number.isNaN(limits[key]) ? "" : limits[key]}
          onChange={(e) =>
            setDraft({ ...draft, limits: { ...limits, [key]: e.target.valueAsNumber } })
          }
        />
        {quota && (
          <small>
            {limits[key] && limits.utilization
              ? "Effective limit · " + target.toLocaleString()
              : "No local limit"}
          </small>
        )}
      </label>
    );
  }
  return (
    <SetupDialog
      title="Model settings"
      close={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            form="model-form"
            disabled={fetching || !!invalid || !model.trim()}
          >
            Save settings
          </button>
        </>
      }
    >
      <form
        id="model-form"
        onSubmit={submit}
        onInvalid={(e) => {
          const field = e.target as HTMLInputElement;
          setShowLimits(!!field.closest(".limit-fields"));
          requestAnimationFrame(() => field.focus());
        }}
      >
        <div className="segmented setup-switch">
          <button type="button" aria-pressed={!showLimits} onClick={() => setShowLimits(false)}>
            Connection
          </button>
          <button type="button" aria-pressed={showLimits} onClick={() => setShowLimits(true)}>
            Limits & budgets
          </button>
        </div>
        <fieldset hidden={showLimits}>
          <label htmlFor="model-provider">Provider</label>
          <select
            className="select"
            id="model-provider"
            disabled={fetching}
            value={provider}
            onChange={(e) => changeProvider(e.target.value as ProviderName)}
          >
            {Object.entries(names).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          {custom && (
            <>
              <label htmlFor="model-base-url">Endpoint URL</label>
              <input
                className="input mono"
                id="model-base-url"
                type="url"
                disabled={fetching}
                required
                placeholder="http://localhost:11434/v1"
                value={baseUrl}
                onChange={(e) => {
                  setDraft({ ...draft, baseUrl: e.target.value, apiKey: "" });
                  clearList();
                }}
              />
              {invalid && endpoint && <small className="setup-error">{invalid}</small>}
            </>
          )}
          <label htmlFor="model-api-key">
            API key{" "}
            <small>
              {apiKey.trim()
                ? "Tab override"
                : custom
                  ? "Endpoint only"
                  : configured
                    ? "Server key available"
                    : configured === false
                      ? "No server key"
                      : "Server status unknown"}
            </small>
          </label>
          <input
            className="input mono"
            type="password"
            id="model-api-key"
            autoComplete="off"
            disabled={fetching}
            value={apiKey}
            placeholder={
              custom
                ? "Optional for local servers"
                : configured
                  ? "Leave blank to use the server key"
                  : "Enter a key for this tab"
            }
            onChange={(e) => {
              setDraft({ ...draft, apiKey: e.target.value });
              clearList();
            }}
          />
          <small>
            {custom
              ? "Blank sends the placeholder “local”. Changing the endpoint clears this key."
              : "Keys entered here are saved for this tab. Set a shared key in the project’s .env file."}
          </small>
          <label htmlFor="model-id">Model ID</label>
          <div className="setup-line">
            <input
              id="model-id"
              className="input mono"
              list="model-options"
              required
              autoComplete="off"
              value={model}
              placeholder="Enter a model ID"
              onChange={(e) => setDraft({ ...draft, model: e.target.value })}
            />
            <datalist id="model-options">
              {(models ?? MODEL_PRESETS[provider]).map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
            <button
              className="btn"
              type="button"
              onClick={() => void fetchList()}
              disabled={!!invalid || fetching}
            >
              <RefreshCw className={fetching ? "spinning" : ""} size={14} />
              {fetching ? "Fetching…" : "Fetch models"}
            </button>
          </div>
          {models && (
            <select
              aria-label="Fetched models"
              value=""
              className="select"
              onChange={(e) => setDraft({ ...draft, model: e.target.value })}
            >
              <option disabled value="">
                Choose from {models.length} available models
              </option>
              {models.map((m) => (
                <option value={m} key={m}>
                  {m}
                </option>
              ))}
            </select>
          )}
          {error && (
            <div role="alert" className="error-banner">
              {error}
            </div>
          )}
          <div className="setup-pair">
            <label>
              Thinking level
              <select
                id="model-thinking-level"
                className="select"
                value={draft.thinkingLevel ?? "default"}
                onChange={(e) =>
                  setDraft({ ...draft, thinkingLevel: e.target.value as ThinkingLevel })
                }
              >
                {THINKING_LEVEL_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.shortLabel}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Max steps per turn
              <input
                className="input"
                id="model-max-steps"
                type="number"
                min={1}
                max={200}
                required
                value={draft.maxSteps ?? ""}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    maxSteps: e.target.value ? Number(e.target.value) : undefined,
                  })
                }
              />
            </label>
          </div>
        </fieldset>
        <fieldset hidden={!showLimits} className="limit-fields">
          <strong>
            {names[provider]} · {model}
          </strong>
          <h3>Provider quotas</h3>
          <small>
            {provider === "gemini" ? "The Gemini starting quota is an estimate. " : ""}These limits
            apply across cases on this server. Zero disables a quota.
          </small>
          <div className="setup-pair">
            {limit("rpm")}
            {limit("tpm")}
            {limit("daily")}
            {limit("utilization")}
          </div>
          <h3>Investigation budgets</h3>
          <small>
            Zero disables a run cap. Retries count as requests. Token counts are estimates.
          </small>
          <div className="setup-pair">
            {limit("requests")}
            {limit("tokens")}
            {limit("request_bytes")}
            {limit("retries")}
            {limit("wait_seconds")}
          </div>
          <small>Requests include history, tools and images. Oversized requests use shorter history and evidence references, then pause if still too large.</small>
          <small>Set retries or wait time to zero to pause immediately on throttling.</small>
          <button
            className="btn btn-sm"
            type="button"
            onClick={() => setDraft({ ...draft, limits: initialLimits(provider) })}
          >
            Restore default limits
          </button>
        </fieldset>
      </form>
    </SetupDialog>
  );
}
