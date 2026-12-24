import { lazy, Suspense, useCallback, useEffect, useState, useRef } from "react";
import {
  Clock3,
  Database,
  FolderSearch,
  Plus,
  ScrollText,
  Settings,
  Fingerprint,
  HardDrive,
  Bookmark,
  ChartNoAxesColumn,
  ListChecks,
  History,
  X,
  Search,
} from "lucide-react";
import {
  caseRequest,
  getCaseSummary,
  getProviderStatus,
  listCases,
  listExtractedFiles,
  listFindings,
  listMessages,
  openPracticeCase,
} from "./api/client";
import type {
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
import { Files, type Target, type Note } from "./components/Files";
import { IconButton, usePanels, View, Status, Disclosure } from "./components/Workspace";
import { useEvidence } from "./components/EvidenceTree";
import { FindingsBoard, useFindingReviews } from "./components/FindingsBoard";
import { IntakeModal, useIntake } from "./components/IntakeModal";
import { ModelSettingsModal } from "./components/ModelSettingsModal";

type TabId = "timeline" | "files" | "evidence" | "artifacts" | "findings" | "audit" | "coverage";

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

const Timeline = lazy(async () => ({ default: (await import("./components/Timeline")).Timeline }));

export function App() {
  const [cases, setCases] = useState<CaseInfo[]>([]);
  const [activeCaseName, setActiveCaseName] = useState<string>("");
  const currentCase = useRef(activeCaseName);
  currentCase.current = activeCaseName;
  const [loadedCase, setLoadedCase] = useState("");
  const [summary, setSummary] = useState<CaseSummary | null>(null);
  const [extractedFiles, setExtractedFiles] = useState<ExtractedFile[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const panels = usePanels();
  const [notes, setNotes] = useState<Note[]>([]);
  const [targetCase, setTargetCase] = useState<string>();
  const [openingPractice, setOpeningPractice] = useState(false);
  const [showIntakeModal, setShowIntakeModal] = useState(false);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [modelConfig, setModelConfig] = useState<ModelConfig>(loadInitialModelConfig);
  const [providerStatus, setProviderStatus] = useState<ProviderStatus | null>(null);

  const refreshCases = useCallback(async (preferredCase?: string, autoOpen = true) => {
    try {
      const items = await listCases();
      setCases(items);
      if (preferredCase) {
        setActiveCaseName(preferredCase);
      } else if (autoOpen && items.length > 0) {
        const firstReal = items.find((c) => !c.is_practice);
        if (firstReal) {
          setActiveCaseName((curr) => curr || firstReal.case_dir_name || firstReal.name);
        }
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load cases");
    }
  }, []);

  const refreshActiveCase = useCallback(async (caseName: string) => {
    if (!caseName) return;
    setLoadError(null);
    try {
      const [sumRes, extractedRes, findingsRes, msgsRes, saved] = await Promise.all([
        getCaseSummary(caseName),
        listExtractedFiles(caseName),
        listFindings(caseName),
        listMessages(caseName),
        caseRequest<Note[]>(caseName, "bookmarks"),
      ]);
      if (currentCase.current !== caseName) return;
      setLoadedCase(caseName);
      setNotes(saved);
      setSummary(sumRes);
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
    panels.close();
    if (activeCaseName) {
      void refreshActiveCase(activeCaseName);
    }
  }, [activeCaseName, refreshActiveCase]);

  function handleSaveModelConfig(next: ModelConfig) {
    setModelConfig(next);
    try {
      sessionStorage.setItem(MODEL_STORAGE_KEY, JSON.stringify(next));
    } catch {
      setLoadError("Settings applied in memory. This browser cannot keep them across reloads.");
    }
  }

  const monitor = useIntake((name) => {
    void refreshCases(undefined, false);
    if (name === currentCase.current) void refreshActiveCase(name);
  }, loadedCase === activeCaseName ? summary?.active_intake : undefined);
  const newCase = () => {
    if (monitor.ticket) {
      setShowIntakeModal(true);
      return;
    }
    setTargetCase(undefined);
    setShowIntakeModal(true);
  };
  async function handleOpenPractice() {
    const existing = cases.find((c) => c.is_practice);
    if (existing) {
      setActiveCaseName(existing.case_dir_name || existing.name);
      return;
    }
    setOpeningPractice(true);
    setLoadError(null);
    try {
      const res = await openPracticeCase();
      await refreshCases(res.case_name);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to open practice case");
    } finally {
      setOpeningPractice(false);
    }
  }
  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand">
            <Fingerprint size={21} />
            <span>DFHarness</span>
          </div>

          <select
            aria-label="Active case"
            className="select case-picker"
            value={activeCaseName}
            onChange={(e) => setActiveCaseName(e.target.value)}
            disabled={cases.length === 0}
          >
            {cases.length === 0 ? (
              <option value="">No cases loaded</option>
            ) : (
              <>
                {!activeCaseName && <option value="">Select case…</option>}
                {cases.map((c) => {
                  const key = c.case_dir_name || c.name;
                  return (
                    <option key={c.id} value={key}>
                      {c.name}
                      {c.is_practice ? " (Practice)" : ""}
                    </option>
                  );
                })}
              </>
            )}
          </select>

          {activeCaseName &&
            (monitor.ticket ? (
              <button className="btn btn-sm intake-link" onClick={() => setShowIntakeModal(true)}>
                {monitor.status}
              </button>
            ) : (
              <button className="btn btn-sm" onClick={newCase} aria-label="New case">
                <Plus size={14} />
                <span>New case</span>
              </button>
            ))}
        </div>
        <div className="topbar-right">
          {summary && panels.controls}
          <button
            className="icon-action"
            title="Model settings"
            aria-label="Model settings"
            onClick={() => setShowSettingsModal(true)}
          >
            <Settings size={16} />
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
        <div className="empty-workspace">
          <Fingerprint size={36} />
          <h1>{activeCaseName && !loadError ? "Opening case…" : "Start an investigation"}</h1>
          {!activeCaseName && !monitor.ticket && (
            <p className="muted">Choose a disk image or explore two sample devices.</p>
          )}
          <div className="actions start-actions">
            <button className="btn btn-primary" onClick={newCase}>
              {monitor.ticket ? (
                monitor.status
              ) : (
                <>
                  <Plus size={15} /> New case
                </>
              )}
            </button>
            {!activeCaseName && (
              <button
                className="btn"
                disabled={openingPractice}
                onClick={() => void handleOpenPractice()}
              >
                {openingPractice ? "Preparing practice case…" : "Open practice case"}
              </button>
            )}
          </div>
        </div>
      ) : (
        <Desk
          key={summary.case.id}
          caseName={activeCaseName}
          summary={summary}
          files={extractedFiles}
          notes={notes}
          setNotes={setNotes}
          findings={findings}
          panels={panels}
          add={() => {
            if (!monitor.ticket) setTargetCase(activeCaseName);
            setShowIntakeModal(true);
          }}
          refresh={() => refreshActiveCase(activeCaseName)}
          agent={(open) => (
            <AgentPanel
              caseName={activeCaseName}
              messages={messages}
              modelConfig={modelConfig}
              onTurnComplete={() => refreshActiveCase(activeCaseName)}
              onSelectAuditId={open}
              onOpenSettings={() => setShowSettingsModal(true)}
              onUpdateModelConfig={handleSaveModelConfig}
            />
          )}
        />
      )}

      {(showIntakeModal || monitor.ticket) && (
        <IntakeModal
          monitor={monitor}
          visible={showIntakeModal}
          existing={cases.map((c) => c.case_dir_name || c.name)}
          targetCase={targetCase}
          onClose={() => setShowIntakeModal(false)}
          openCase={(newCaseName) => {
            setShowIntakeModal(false);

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

type DeskProps = {
  caseName: string;
  summary: CaseSummary;
  files: ExtractedFile[];
  findings: Finding[];
  notes: Note[];
  setNotes: (items: Note[]) => void;
  add: () => void;
  refresh: () => void;
  panels: ReturnType<typeof usePanels>;
  agent: (open: (id: number) => void) => React.ReactNode;
};
const tabs = [
  ["evidence", "Evidence", HardDrive],
  ["files", "Files", FolderSearch],
  ["timeline", "Timeline", Clock3],
  ["artifacts", "SQL", Database],
  ["findings", "Findings", ListChecks],
  ["audit", "Audit", ScrollText],
  ["coverage", "Coverage", ChartNoAxesColumn],
] as const;

function Desk({
  caseName,
  summary,
  files,
  findings,
  notes,
  setNotes,
  refresh,
  add,
  panels,
  agent,
}: DeskProps) {
  const [tab, setTab] = useState<TabId>("evidence");
  const reviews = useFindingReviews(caseName, refresh);
  const [trail, setTrail] = useState<number[]>([]);
  const citation = trail.at(-1);
  function setCitation(id?: number) {
    setTrail(id == null ? [] : [id]);
  }
  const [request, setRequest] = useState<{ target: Target | number | Note }>();
  function go(id: TabId) {
    setTab(id);
    panels.close();
  }
  function focus(target: Target | number | Note) {
    setRequest({ target });
    setCitation(undefined);
    go("files");
  }
  const { explorer, body, source } = useEvidence({
    active: tab === "evidence",
    caseName,
    sources: summary.evidence,
    partitions: summary.partitions,
    files,
    add,
    activate: () => go("evidence"),
    focus,
    open: setCitation,
    refresh,
  });
  const [noteError, setNoteError] = useState("");
  async function removeNote(n: Note) {
    if (!confirm("Remove “" + n.label + "” from this case?")) return;
    setNoteError("");
    try {
      setNotes(await caseRequest<Note[]>(caseName, "bookmarks/" + n.id, "DELETE"));
    } catch (e) {
      setNoteError(String(e));
    }
  }
  function group(saved: boolean) {
    const items = notes.filter((n) => (n.kind === "search") === saved);
    const Icon = saved ? Search : Bookmark;
    return (
      <Disclosure title={saved ? "Saved searches" : "Bookmarks"} extra={items.length}>
        {items.length === 0 ? (
          <span className="muted">{saved ? "No saved searches" : "No bookmarks"}</span>
        ) : (
          items.map((n) => (
            <div key={n.id} className="saved-row">
              <button
                className="rail-note"
                title={n.label}
                onClick={() =>
                  n.kind === "audit" ? setCitation(n.audit_id) : focus(saved ? n : n.file)
                }
              >
                <Icon size={14} />
                <span>{n.label}</span>
              </button>
              <IconButton label={"Remove " + n.label} onClick={() => void removeNote(n)}>
                <X size={13} />
              </IconButton>
            </div>
          ))
        )}
      </Disclosure>
    );
  }
  return (
    <>
      <div className="workspace">
        {panels.shade}
        {panels.pane(
          "left",
          <aside className="explorer" aria-label="Evidence explorer">
            {explorer}
            <div className="saved">
              {group(false)}
              {group(true)}
              {noteError && <p role="alert">{noteError}</p>}
            </div>
          </aside>
        )}
        <main className="left-pane">
          <nav className="tabs" aria-label="Case views">
            {tabs.map(([id, label, Icon]) => (
              <button
                key={id}
                className={"tab-btn" + (id === tab ? " active" : "")}
                aria-current={tab === id ? "page" : undefined}
                onClick={() => go(id)}
              >
                <Icon size={15} />
                {label}
                {id === "findings" && findings.length > 0 && (
                  <span className="tab-count">{findings.length}</span>
                )}
              </button>
            ))}
          </nav>
          <View active={tab === "evidence"}>{body}</View>
          <View active={tab === "files"}>
            <Files
              caseName={caseName}
              summary={summary}
              files={files}
              request={request}
              setNotes={setNotes}
              open={setCitation}
              refresh={refresh}
            />
          </View>
          <View active={tab === "timeline"}>
            <Suspense fallback={<p className="muted">Loading timeline…</p>}>
              <Timeline
                key={summary.evidence.map((s) => s.evidence_id + s.status).join(",")}
                caseName={caseName}
                summary={summary}
                open={setCitation}
                focus={focus}
                refresh={refresh}
              />
            </Suspense>
          </View>
          <View active={tab === "artifacts"}>
            <ArtifactTables
              caseName={caseName}
              artifactTables={summary.artifact_tables}
              onAuditRecorded={refresh}
              open={setCitation}
              focus={focus}
            />
          </View>
          <View active={tab === "findings"}>
            <FindingsBoard
              coverage={summary.coverage}
              caseName={caseName}
              findings={findings}
              reviews={reviews}
              onSelectAuditId={setCitation}
            />
          </View>
          <View active={tab === "audit"}>
            <AuditLog caseName={caseName} summary={summary} open={setCitation} />
          </View>
          <View active={tab === "coverage"}>
            <Coverage key={caseName} report={summary.coverage} open={setCitation} />
          </View>
        </main>
        {panels.pane("right", agent(setCitation))}
        {citation != null && (
          <Review
            key={citation}
            caseName={caseName}
            id={citation}
            findings={findings}
            focus={focus}
            close={() => setCitation(undefined)}
            refresh={refresh}
            reviews={reviews}
            back={trail.length > 1 ? () => setTrail(trail.slice(0, -1)) : undefined}
            select={(id) => setTrail([...trail, id])}
          />
        )}
      </div>
      <footer className="statusbar">
        <Status state={summary.case.status} />
        <span>
          {summary.evidence.length} {summary.evidence.length === 1 ? "source" : "sources"}
        </span>
        <span>
          {summary.artifact_tables.filesystem_entries == null
            ? "No filesystem index"
            : summary.artifact_tables.filesystem_entries.toLocaleString() + " filesystem records"}
        </span>
        <span>
          {findings.length} {findings.length === 1 ? "finding" : "findings"}
        </span>
        <button onClick={() => go("audit")}>
          <History size={13} />
          {summary.audit_log_count.toLocaleString()}{" "}
          {summary.audit_log_count === 1 ? "audit record" : "audit records"}
        </button>
        <span>{tab === "evidence" ? source : ""} &nbsp; UTC</span>
      </footer>
    </>
  );
}
