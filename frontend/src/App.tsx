import { useCallback, useEffect, useState, useRef } from "react";
import { Database, FolderSearch, Plus, ScrollText, Settings, ShieldAlert } from "lucide-react";
import {
  getAuditLog,
  getCaseSummary,
  getProviderStatus,
  listCases,
  listExtractedFiles,
  listFindings,
  listMessages,
} from "./api/client";
import type {
  AuditEntry,
  CaseInfo,
  CaseSummary,
  ChatMessage,
  ExtractedFile,
  Finding,
  ModelConfig,
  ProviderStatus,
} from "./api/types";
import { Review, Coverage } from "./components/Review";
import { AgentPanel } from "./components/AgentPanel";
import { ArtifactTables } from "./components/ArtifactTables";
import { AuditLog } from "./components/AuditLog";
import { Files, type Target } from "./components/Files";
import { EvidenceTree } from "./components/EvidenceTree";
import { FindingsBoard } from "./components/FindingsBoard";
import { IntakeModal } from "./components/IntakeModal";
import { ModelSettingsModal } from "./components/ModelSettingsModal";

type TabId = "files" | "evidence" | "artifacts" | "findings" | "audit" | "coverage";

const MODEL_STORAGE_KEY = "dfharness_model_config_v1";

function loadInitialModelConfig(): ModelConfig {
  try {
    const raw = sessionStorage.getItem(MODEL_STORAGE_KEY);
    if (raw) {
      return JSON.parse(raw) as ModelConfig;
    }
  } catch {
    // Fall back to defaults
  }
  return {
    provider: "openai",
    model: "gpt-4o",
    apiKey: "",
    baseUrl: "",
    maxSteps: 50,
    thinkingLevel: "default",
  };
}

function hasSavedSessionModelConfig(): boolean {
  try {
    return Boolean(sessionStorage.getItem(MODEL_STORAGE_KEY));
  } catch {
    return false;
  }
}

function getInitialQueryCase(): string | undefined {
  const params = new URLSearchParams(window.location.search);
  const val = params.get("case");
  return val && val.trim() ? val.trim() : undefined;
}

export function App() {
  const [cases, setCases] = useState<CaseInfo[]>([]);
  const [activeCaseName, setActiveCaseName] = useState<string>("");
  const currentCase = useRef(activeCaseName);
  currentCase.current = activeCaseName;
  const [loadedCase, setLoadedCase] = useState("");
  const [summary, setSummary] = useState<CaseSummary | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [extractedFiles, setExtractedFiles] = useState<ExtractedFile[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [fileFocus, setFileFocus] = useState<{
    caseName: string;
    target: Target | number;
    key: number;
  }>();
  function focusFile(target: Target | number) {
    setFileFocus({ caseName: activeCaseName, target, key: Date.now() });
    setHighlightedAuditId(null);
    setActiveTab("files");
  }
  const [activeTab, setActiveTab] = useState<TabId>("evidence");
  const [highlightedAuditId, setHighlightedAuditId] = useState<number | null>(null);
  const [targetCase, setTargetCase] = useState<string>();
  const [showIntakeModal, setShowIntakeModal] = useState(false);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [modelConfig, setModelConfig] = useState<ModelConfig>(loadInitialModelConfig);
  const [providerStatus, setProviderStatus] = useState<ProviderStatus | null>(null);

  const refreshCases = useCallback(async (preferredCase?: string) => {
    try {
      const items = await listCases();
      setCases(items);
      if (preferredCase) {
        setActiveCaseName(preferredCase);
      } else if (items.length > 0) {
        setActiveCaseName((curr) => curr || items[0].case_dir_name || items[0].name);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load cases");
    }
  }, []);

  const refreshActiveCase = useCallback(async (caseName: string) => {
    if (!caseName) return;
    setLoadError(null);
    try {
      const [sumRes, auditRes, extractedRes, findingsRes, msgsRes] = await Promise.all([
        getCaseSummary(caseName),
        getAuditLog(caseName, 500, 0),
        listExtractedFiles(caseName),
        listFindings(caseName),
        listMessages(caseName),
      ]);
      if (currentCase.current !== caseName) return;
      setLoadedCase(caseName);
      setSummary(sumRes);
      setAuditEntries(auditRes);
      setExtractedFiles(extractedRes);
      setFindings(findingsRes);
      setMessages(msgsRes);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load case data");
    }
  }, []);

  useEffect(() => {
    void refreshCases(getInitialQueryCase());
    void getProviderStatus()
      .then((status) => {
        setProviderStatus(status);
        if (!hasSavedSessionModelConfig()) {
          setModelConfig((prev) => ({
            ...prev,
            provider: status.default_provider,
            model: status.default_model,
          }));
        }
      })
      .catch(() => {
        // Ignore provider status check failures
      });
  }, [refreshCases]);

  useEffect(() => {
    setHighlightedAuditId(null);
    if (activeCaseName) {
      void refreshActiveCase(activeCaseName);
    }
  }, [activeCaseName, refreshActiveCase]);

  function handleSaveModelConfig(next: ModelConfig) {
    setModelConfig(next);
    sessionStorage.setItem(MODEL_STORAGE_KEY, JSON.stringify(next));
  }

  function handleJumpToAudit(auditId: number) {
    setHighlightedAuditId(auditId);
  }

  const unverifiedCount = findings.filter((f) => f.status === "unverified").length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand">
            <ShieldAlert size={16} color="#3b82f6" />
            <span>DFHarness</span>
          </div>

          <select
            className="select mono"
            value={activeCaseName}
            onChange={(e) => setActiveCaseName(e.target.value)}
            disabled={cases.length === 0}
          >
            {cases.length === 0 ? (
              <option value="">No cases loaded</option>
            ) : (
              cases.map((c) => {
                const key = c.case_dir_name || c.name;
                return (
                  <option key={c.id} value={key}>
                    {c.name} ({c.status})
                  </option>
                );
              })
            )}
          </select>

          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              setTargetCase(undefined);
              setShowIntakeModal(true);
            }}
          >
            <Plus size={13} />
            <span>New case</span>
          </button>
        </div>

        <div className="topbar-right">
          {summary && (
            <span className="pill mono">
              {summary.evidence.length} source{summary.evidence.length === 1 ? "" : "s"}
            </span>
          )}
          <button type="button" className="btn btn-sm" onClick={() => setShowSettingsModal(true)}>
            <Settings size={13} />
            <span>{modelConfig.provider}</span>
            {(modelConfig.apiKey ||
              (providerStatus &&
                modelConfig.provider !== "openai_compatible" &&
                providerStatus.providers[modelConfig.provider])) && (
              <span className="badge badge-verified" style={{ padding: "0 4px" }}>
                key
              </span>
            )}
          </button>
        </div>
      </header>

      {loadError && (
        <div style={{ padding: "8px 14px 0 14px" }}>
          <div className="error-banner" style={{ marginBottom: 0 }}>
            {loadError}
          </div>
        </div>
      )}

      {!activeCaseName || loadedCase !== activeCaseName || !summary ? (
        <div className="pane-body">
          <div className="panel-card" style={{ maxWidth: 560, margin: "40px auto" }}>
            <div className="panel-header">
              <span className="panel-title">No Forensic Case Selected</span>
            </div>
            <p className="muted">
              Run intake on a disk or removable media image (.dd, .raw, .E01) to compute its SHA-256
              hash, discover partitions, and populate case.sqlite and artifacts.duckdb.
            </p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setTargetCase(undefined);
                setShowIntakeModal(true);
              }}
            >
              <Plus size={14} />
              <span>Run Image Intake</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="workspace">
          <div className="left-pane">
            <nav className="tabs">
              <button
                type="button"
                className={`tab-btn ${activeTab === "evidence" ? "active" : ""}`}
                onClick={() => setActiveTab("evidence")}
              >
                <FolderSearch size={14} />
                <span>Evidence</span>
                <span className="tab-count">{summary.evidence.length}</span>
              </button>

              <button
                type="button"
                className={"tab-btn " + (activeTab === "files" ? "active" : "")}
                onClick={() => {
                  setFileFocus(undefined);
                  setActiveTab("files");
                }}
              >
                Files
              </button>
              <button
                type="button"
                className={`tab-btn ${activeTab === "artifacts" ? "active" : ""}`}
                onClick={() => setActiveTab("artifacts")}
              >
                <Database size={14} />
                <span>Artifacts (SQL)</span>
                <span className="tab-count">{Object.keys(summary.artifact_tables).length}</span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "findings" ? "active" : ""}`}
                onClick={() => setActiveTab("findings")}
              >
                <ShieldAlert size={14} />
                <span>Findings</span>
                <span className="tab-count">
                  {unverifiedCount > 0 ? `${unverifiedCount} new` : findings.length}
                </span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "audit" ? "active" : ""}`}
                onClick={() => setActiveTab("audit")}
              >
                <ScrollText size={14} />
                <span>Audit Log</span>
                <span className="tab-count">
                  {auditEntries.filter((e) => e.initiator === "agent").length}
                </span>
              </button>
              <button
                className={"tab-btn " + (activeTab === "coverage" ? "active" : "")}
                onClick={() => setActiveTab("coverage")}
              >
                Coverage
              </button>
            </nav>

            <div className="pane-body">
              {activeTab === "files" && (
                <Files
                  key={activeCaseName + fileFocus?.key}
                  caseName={activeCaseName}
                  summary={summary}
                  files={extractedFiles}
                  initial={fileFocus?.caseName === activeCaseName ? fileFocus.target : undefined}
                  open={handleJumpToAudit}
                  refresh={() => void refreshActiveCase(activeCaseName)}
                />
              )}
              {activeTab === "coverage" && (
                <Coverage report={summary.coverage} open={handleJumpToAudit} />
              )}
              {activeTab === "evidence" && (
                <EvidenceTree
                  key={summary.case.id + summary.evidence.length}
                  focus={focusFile}
                  sources={summary.evidence}
                  onAdd={() => {
                    setTargetCase(activeCaseName);
                    setShowIntakeModal(true);
                  }}
                  caseName={activeCaseName}
                  partitions={summary.partitions}
                  extractedFiles={extractedFiles}
                  onSelectAuditId={handleJumpToAudit}
                  onAuditRecorded={() => {
                    void getAuditLog(activeCaseName, 500, 0).then((rows) => {
                      if (currentCase.current === activeCaseName) setAuditEntries(rows);
                    });
                  }}
                />
              )}

              {activeTab === "artifacts" && (
                <ArtifactTables
                  caseName={activeCaseName}
                  artifactTables={summary.artifact_tables}
                  onAuditRecorded={() => {
                    void refreshActiveCase(activeCaseName);
                  }}
                />
              )}

              {activeTab === "findings" && (
                <FindingsBoard
                  caseName={activeCaseName}
                  findings={findings}
                  onFindingsChanged={() => {
                    void refreshActiveCase(activeCaseName);
                  }}
                  onSelectAuditId={handleJumpToAudit}
                />
              )}

              {activeTab === "audit" && (
                <AuditLog entries={auditEntries} open={handleJumpToAudit} />
              )}
            </div>
          </div>

          {highlightedAuditId !== null && (
            <Review
              key={activeCaseName + ":" + highlightedAuditId}
              caseName={activeCaseName}
              focus={focusFile}
              id={highlightedAuditId}
              findings={findings}
              close={() => setHighlightedAuditId(null)}
              refresh={() => void refreshActiveCase(activeCaseName)}
              select={handleJumpToAudit}
            />
          )}
          <AgentPanel
            key={activeCaseName}
            caseName={activeCaseName}
            messages={messages}
            modelConfig={modelConfig}
            onTurnComplete={() => refreshActiveCase(activeCaseName)}
            onSelectAuditId={handleJumpToAudit}
            onOpenSettings={() => setShowSettingsModal(true)}
            onUpdateModelConfig={handleSaveModelConfig}
          />
        </div>
      )}

      {showIntakeModal && (
        <IntakeModal
          targetCase={targetCase}
          onClose={() => setShowIntakeModal(false)}
          onSuccess={(newCaseName) => {
            setShowIntakeModal(false);
            setActiveTab("evidence");
            void refreshCases(newCaseName);
            if (newCaseName === activeCaseName) void refreshActiveCase(newCaseName);
          }}
        />
      )}

      {showSettingsModal && (
        <ModelSettingsModal
          config={modelConfig}
          providerStatus={providerStatus}
          onSave={handleSaveModelConfig}
          onClose={() => setShowSettingsModal(false)}
        />
      )}
    </div>
  );
}
