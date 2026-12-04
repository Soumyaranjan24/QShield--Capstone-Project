import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  BookOpen,
  CheckCircle2,
  Code2,
  Download,
  FileCode,
  History,
  LayoutDashboard,
  Play,
  RotateCcw,
  ShieldCheck,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { apiClient } from "./api/client";
import { DiffViewer } from "./components/DiffViewer";
import { StatusBadge } from "./components/StatusBadge";
import type {
  DashboardResponse,
  MigrationRecord,
  RecipeSpec,
} from "./types/migration";

type NavPage = "dashboard" | "upload" | "workspace" | "history" | "recipes";
type WorkspaceTab = "analysis" | "execution" | "results" | "manual_review" | "downloads";

const ACTIVE_STATES = new Set([
  "QUEUED",
  "ANALYZING",
  "TRANSFORMING",
  "VALIDATING",
  "PACKAGING",
]);

const PIPELINE_STAGES = [
  "PENDING",
  "ANALYZING",
  "TRANSFORMING",
  "VALIDATING",
  "PACKAGING",
  "FINALIZED",
];

export const App: React.FC = () => {
  const [nav, setNav] = useState<NavPage>("dashboard");
  const [wsTab, setWsTab] = useState<WorkspaceTab>("analysis");
  const [dashboard, setDashboard] = useState<DashboardResponse | null>(null);
  const [recipes, setRecipes] = useState<RecipeSpec[]>([]);
  const [activeMigration, setActiveMigration] = useState<MigrationRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [projectName, setProjectName] = useState("");
  const [uploadPct, setUploadPct] = useState<number>(0);
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [useAi, setUseAi] = useState(false);
  const [aiDisclosure, setAiDisclosure] = useState(false);

  const loadDashboard = useCallback(async () => {
    try {
      const data = await apiClient.listMigrations();
      setDashboard(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load migrations.");
    }
  }, []);

  const loadRecipes = useCallback(async () => {
    try {
      const list = await apiClient.listRecipes();
      setRecipes(list);
    } catch {
      // non-fatal
    }
  }, []);

  useEffect(() => {
    loadDashboard();
    loadRecipes();
  }, [loadDashboard, loadRecipes]);

  // Real backend polling while migration job is active
  useEffect(() => {
    if (!activeMigration || !ACTIVE_STATES.has(activeMigration.status)) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const updated = await apiClient.getMigration(activeMigration.migration_id);
        setActiveMigration(updated);
        if (!ACTIVE_STATES.has(updated.status)) {
          loadDashboard();
          if (updated.diffs.length > 0) setWsTab("results");
          else if (updated.status === "MANUAL_REVIEW") setWsTab("manual_review");
        }
      } catch {
        // retry on next tick
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeMigration, loadDashboard]);

  const openMigration = async (id: string, tab: WorkspaceTab = "analysis") => {
    setError(null);
    setLoading(true);
    try {
      const rec = await apiClient.getMigration(id);
      setActiveMigration(rec);
      setWsTab(
        rec.diffs.length > 0 && tab === "analysis"
          ? "results"
          : rec.status === "MANUAL_REVIEW" && tab === "analysis"
          ? "manual_review"
          : tab
      );
      setNav("workspace");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load migration.");
    } finally {
      setLoading(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;
    if (!selectedFile.name.toLowerCase().endsWith(".zip")) {
      setError("Please upload a valid .zip repository archive.");
      return;
    }
    setError(null);
    setUploading(true);
    setUploadPct(0);
    try {
      const rec = await apiClient.uploadRepository(selectedFile, projectName, setUploadPct);
      setActiveMigration(rec);
      setSelectedFile(null);
      setProjectName("");
      setWsTab("analysis");
      setNav("workspace");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleStartMigration = async () => {
    if (!activeMigration) return;
    setError(null);
    try {
      const rec = await apiClient.startMigration(
        activeMigration.migration_id,
        useAi,
        aiDisclosure
      );
      setActiveMigration(rec);
      setWsTab("execution");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start migration.");
    }
  };

  const handleCancel = async () => {
    if (!activeMigration) return;
    setError(null);
    try {
      const rec = await apiClient.cancelMigration(activeMigration.migration_id);
      setActiveMigration(rec);
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel migration.");
    }
  };

  const handleRollback = async () => {
    if (!activeMigration) return;
    setError(null);
    try {
      await apiClient.rollbackMigration(activeMigration.migration_id);
      const rec = await apiClient.getMigration(activeMigration.migration_id);
      setActiveMigration(rec);
      setWsTab("analysis");
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollback failed.");
    }
  };

  const isRunning = activeMigration ? ACTIVE_STATES.has(activeMigration.status) : false;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="brand-title">QShield Migration</div>
            <div className="brand-sub">Automated Crypto Engine</div>
          </div>
        </div>

        <nav className="nav-list">
          <button className={`nav-btn ${nav === "dashboard" ? "active" : ""}`} onClick={() => setNav("dashboard")}>
            <LayoutDashboard size={16} /> Dashboard
          </button>
          <button className={`nav-btn ${nav === "upload" ? "active" : ""}`} onClick={() => setNav("upload")}>
            <UploadCloud size={16} /> Upload Repository
          </button>
          {activeMigration && (
            <button className={`nav-btn ${nav === "workspace" ? "active" : ""}`} onClick={() => setNav("workspace")}>
              <Code2 size={16} /> Active Migration
            </button>
          )}
          <button className={`nav-btn ${nav === "history" ? "active" : ""}`} onClick={() => setNav("history")}>
            <History size={16} /> Migration History
          </button>
          <button className={`nav-btn ${nav === "recipes" ? "active" : ""}`} onClick={() => setNav("recipes")}>
            <BookOpen size={16} /> Recipe Registry
          </button>
        </nav>

        <div className="sidebar-footer">
          <div>Supported AST Engines</div>
          <div style={{ color: "#cbd5e1", marginTop: 4 }}>Python · Java · C · C++</div>
          <div style={{ marginTop: 6 }}>Zero manual algorithm selection</div>
        </div>
      </aside>

      <main className="main-area">
        {error && (
          <div className="alert alert-danger" role="alert">
            <strong>Error:</strong> {error}
          </div>
        )}

        {nav === "dashboard" && (
          <div>
            <div className="page-header">
              <div>
                <h1 className="page-title">Cryptographic Migration Dashboard</h1>
                <p className="page-subtitle">
                  Automatic multi-language detection, context-aware recipe selection, AST transformation, and isolated validation.
                </p>
              </div>
              <button className="btn btn-primary" onClick={() => setNav("upload")}>
                <UploadCloud size={16} /> New Migration Assessment
              </button>
            </div>

            <div className="stats-grid">
              <div className="stat-card">
                <div className="stat-label">Total Assessments</div>
                <div className="stat-value">{dashboard?.stats.total ?? 0}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Completed</div>
                <div className="stat-value" style={{ color: "var(--success)" }}>
                  {dashboard?.stats.completed ?? 0}
                </div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Partial / Manual Review</div>
                <div className="stat-value" style={{ color: "var(--warning)" }}>
                  {(dashboard?.stats.partial ?? 0) + (dashboard?.stats.manual_review ?? 0)}
                </div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Failed</div>
                <div className="stat-value" style={{ color: "var(--danger)" }}>
                  {dashboard?.stats.failed ?? 0}
                </div>
              </div>
              <div className="stat-card">
                <div className="stat-label">Ready Recipes</div>
                <div className="stat-value">{recipes.filter((r) => r.status === "READY").length}</div>
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">
                <Activity size={17} /> Recent Migration Activity
              </h2>
              {!dashboard || dashboard.items.length === 0 ? (
                <div style={{ padding: "24px 0", textAlign: "center", color: "var(--text-muted)" }}>
                  No migration assessments recorded yet. Upload a repository ZIP to begin automatic analysis.
                </div>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Migration ID</th>
                        <th>Project</th>
                        <th>Languages Detected</th>
                        <th>Findings</th>
                        <th>Status</th>
                        <th>Validation</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dashboard.items.slice(0, 8).map((item) => (
                        <tr key={item.migration_id}>
                          <td className="mono">{item.migration_id}</td>
                          <td>
                            <strong>{item.project_name}</strong>
                            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{item.archive_filename}</div>
                          </td>
                          <td>
                            {item.languages.length > 0
                              ? item.languages.join(", ")
                              : "None"}
                          </td>
                          <td>
                            {item.findings_count} total ({item.migrated_count} migrated, {item.manual_review_count} manual)
                          </td>
                          <td><StatusBadge value={item.status} /></td>
                          <td><StatusBadge value={item.validation_status} /></td>
                          <td>
                            <button className="btn" onClick={() => openMigration(item.migration_id)}>
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}

        {nav === "upload" && (
          <div>
            <div className="page-header">
              <div>
                <h1 className="page-title">Upload Software Repository</h1>
                <p className="page-subtitle">
                  Upload a `.zip` repository archive. QShield automatically identifies Python, Java, C, and C++ source files and cryptographic contexts.
                </p>
              </div>
            </div>

            <form className="card" onSubmit={handleUpload}>
              <div
                className={`upload-zone ${dragOver ? "drag-over" : ""}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOver(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) setSelectedFile(file);
                }}
                onClick={() => document.getElementById("repo-file-input")?.click()}
              >
                <UploadCloud size={36} color="var(--accent)" />
                <div style={{ fontWeight: 600, marginTop: 10 }}>
                  {selectedFile ? selectedFile.name : "Drop repository .zip archive here or click to browse"}
                </div>
                <div style={{ fontSize: 12.5, color: "var(--text-muted)", marginTop: 4 }}>
                  {selectedFile
                    ? `${(selectedFile.size / 1024).toFixed(1)} KB ready for isolated analysis`
                    : "Max 50 MB compressed · Path traversal & symlink protected"}
                </div>
                <input
                  id="repo-file-input"
                  type="file"
                  accept=".zip"
                  style={{ display: "none" }}
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                />
              </div>

              <div style={{ marginTop: 16 }}>
                <label style={{ display: "block", fontSize: 13, fontWeight: 600, marginBottom: 6 }}>
                  Project Label (Optional)
                </label>
                <input
                  type="text"
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  placeholder="Defaults to archive filename"
                  style={{
                    width: "100%",
                    maxWidth: 420,
                    padding: "8px 12px",
                    borderRadius: 8,
                    border: "1px solid var(--border)",
                    fontSize: 13.5,
                  }}
                />
              </div>

              <div className="alert alert-info" style={{ marginTop: 16 }}>
                <strong>Automatic Detection Policy:</strong> No programming language, algorithm, or recipe selection is required. The engine determines everything from AST & manifest evidence.
              </div>

              {uploading && (
                <div>
                  <div style={{ fontSize: 12.5, fontWeight: 600 }}>Uploading & analyzing repository: {uploadPct}%</div>
                  <div className="progress-bar">
                    <div className="progress-fill" style={{ width: `${uploadPct}%` }} />
                  </div>
                </div>
              )}

              <div style={{ marginTop: 18, display: "flex", gap: 10 }}>
                <button type="submit" className="btn btn-primary" disabled={!selectedFile || uploading}>
                  <UploadCloud size={16} /> {uploading ? "Uploading & Inspecting..." : "Upload & Analyze Repository"}
                </button>
              </div>
            </form>
          </div>
        )}

        {nav === "workspace" && activeMigration && (
          <div>
            <div className="page-header">
              <div>
                <h1 className="page-title">
                  {activeMigration.project_name}{" "}
                  <StatusBadge value={activeMigration.status} />
                </h1>
                <p className="page-subtitle mono">
                  {activeMigration.migration_id} · Archive: {activeMigration.archive_filename} · SHA-256: {activeMigration.archive_sha256.slice(0, 16)}...
                </p>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {(activeMigration.status === "PENDING" ||
                  ["COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "MANUAL_REVIEW"].includes(activeMigration.status)) && (
                  <button className="btn btn-primary" onClick={handleStartMigration} disabled={isRunning}>
                    <Play size={15} /> {activeMigration.attempts.length > 0 ? "Re-run Migration" : "Start Migration"}
                  </button>
                )}
                {isRunning && (
                  <button className="btn btn-danger" onClick={handleCancel}>
                    <XCircle size={15} /> Cancel
                  </button>
                )}
                {activeMigration.rollback_available && activeMigration.diffs.length > 0 && !isRunning && (
                  <button className="btn" onClick={handleRollback}>
                    <RotateCcw size={15} /> Rollback to Baseline
                  </button>
                )}
              </div>
            </div>

            <div className="tabs">
              <button className={`tab-btn ${wsTab === "analysis" ? "active" : ""}`} onClick={() => setWsTab("analysis")}>
                Analysis ({activeMigration.findings.length})
              </button>
              <button className={`tab-btn ${wsTab === "execution" ? "active" : ""}`} onClick={() => setWsTab("execution")}>
                Execution & Logs
              </button>
              <button className={`tab-btn ${wsTab === "results" ? "active" : ""}`} onClick={() => setWsTab("results")}>
                Results & Diffs ({activeMigration.diffs.length})
              </button>
              <button className={`tab-btn ${wsTab === "manual_review" ? "active" : ""}`} onClick={() => setWsTab("manual_review")}>
                Manual Review ({activeMigration.findings.filter((f) => f.disposition === "MANUAL_REVIEW").length})
              </button>
              <button className={`tab-btn ${wsTab === "downloads" ? "active" : ""}`} onClick={() => setWsTab("downloads")}>
                Downloads & Report
              </button>
            </div>

            {wsTab === "analysis" && (
              <>
                <div className="card">
                  <h2 className="card-title"><FileCode size={17} /> Automatically Detected Languages</h2>
                  <div className="grid-2">
                    {activeMigration.languages_detected.map((lang) => (
                      <div key={lang.language} style={{ border: "1px solid var(--border)", borderRadius: 8, padding: 12 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <strong style={{ textTransform: "uppercase" }}>{lang.language}</strong>
                          <span className="badge badge-info">Confidence {(lang.confidence * 100).toFixed(0)}%</span>
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 6 }}>
                          {lang.file_count} source file(s): <span className="mono">{lang.files.join(", ")}</span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
                          Libraries: {Object.keys(lang.detected_libraries).join(", ") || "None detected"}
                        </div>
                        {lang.manifests.length > 0 && (
                          <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                            Manifests: <span className="mono">{lang.manifests.join(", ")}</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="card">
                  <h2 className="card-title"><ShieldCheck size={17} /> Cryptographic Context Findings</h2>
                  <div style={{ marginBottom: 12, fontSize: 12.5, color: "var(--text-secondary)" }}>
                    <label style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                      <input
                        type="checkbox"
                        checked={useAi && aiDisclosure}
                        onChange={(e) => {
                          setUseAi(e.target.checked);
                          setAiDisclosure(e.target.checked);
                        }}
                      />
                      Enable optional local Ollama explanation for MANUAL_REVIEW findings (code snippets stay on local host only)
                    </label>
                  </div>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>File & Line</th>
                          <th>Language</th>
                          <th>Algorithm / API</th>
                          <th>Detected Operation</th>
                          <th>Disposition</th>
                          <th>Auto-Matched Recipe</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeMigration.findings.map((f) => (
                          <tr key={f.finding_id}>
                            <td className="mono">{f.file_path}:{f.line_number}</td>
                            <td>{f.language}</td>
                            <td>
                              <strong>{f.algorithm}</strong>
                              <div className="mono" style={{ color: "var(--text-muted)" }}>{f.api}</div>
                            </td>
                            <td>{f.operation}</td>
                            <td><StatusBadge value={f.disposition} /></td>
                            <td>
                              {f.matched_recipe_id ? (
                                <div>
                                  <span className="mono">{f.matched_recipe_id}</span>
                                  <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                                    → {f.replacement_algorithm}
                                  </div>
                                </div>
                              ) : (
                                <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                                  {f.manual_review_reason || "Not applicable"}
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )}

            {wsTab === "execution" && (
              <div className="card">
                <h2 className="card-title"><Activity size={17} /> Real Backend Execution State</h2>
                <p style={{ fontSize: 13.5, marginTop: 0 }}>{activeMigration.progress_detail}</p>
                <div className="stage-strip">
                  {PIPELINE_STAGES.map((st) => {
                    const current = activeMigration.current_stage;
                    const idxCurrent = PIPELINE_STAGES.indexOf(current);
                    const idxThis = PIPELINE_STAGES.indexOf(st);
                    const isDone =
                      ["COMPLETED", "PARTIAL", "MANUAL_REVIEW"].includes(activeMigration.status) ||
                      (idxCurrent > idxThis && idxThis !== -1);
                    const isActive = current === st && isRunning;
                    return (
                      <div
                        key={st}
                        className={`stage-pill ${isActive ? "active" : isDone ? "done" : ""}`}
                      >
                        {st}
                      </div>
                    );
                  })}
                </div>
                <h3 style={{ fontSize: 13.5, marginTop: 18 }}>Execution Log</h3>
                <pre
                  className="diff-pre"
                  style={{ background: "#0f172a", color: "#cbd5e1", borderRadius: 8, maxHeight: 340 }}
                >
                  {activeMigration.logs.join("\n") || "Waiting for execution..."}
                </pre>
              </div>
            )}

            {wsTab === "results" && (
              <>
                <div className="card">
                  <h2 className="card-title">
                    <CheckCircle2 size={17} /> 6-Stage Validation Summary{" "}
                    <StatusBadge value={activeMigration.validation.overall_status} />
                  </h2>
                  <div className="stage-strip">
                    {Object.entries(activeMigration.validation.stages).map(([stage, st]) => (
                      <div key={stage} style={{ display: "flex", alignItems: "center", gap: 6, marginRight: 10 }}>
                        <span style={{ fontSize: 12.5, fontWeight: 600 }}>{stage}:</span>
                        <StatusBadge value={st} />
                      </div>
                    ))}
                  </div>
                  <div className="table-wrap" style={{ marginTop: 10 }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Stage</th>
                          <th>Check</th>
                          <th>File</th>
                          <th>Status</th>
                          <th>Evidence / Details</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeMigration.validation.checks.map((chk, idx) => (
                          <tr key={idx}>
                            <td className="mono">{chk.stage}</td>
                            <td>{chk.name}</td>
                            <td className="mono">{chk.file_path || "—"}</td>
                            <td><StatusBadge value={chk.status} /></td>
                            <td style={{ fontSize: 12.5 }}>{chk.details}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {activeMigration.dependency_updates.length > 0 && (
                  <div className="card">
                    <h2 className="card-title">Dependency Manifest Updates</h2>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Manifest</th>
                            <th>Manager</th>
                            <th>Package</th>
                            <th>Action</th>
                            <th>Details</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeMigration.dependency_updates.map((dep, i) => (
                            <tr key={i}>
                              <td className="mono">{dep.manifest_path}</td>
                              <td>{dep.manager}</td>
                              <td className="mono">{dep.package_name} {dep.version_constraint}</td>
                              <td>{dep.action}</td>
                              <td>{dep.details}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                <div className="card">
                  <h2 className="card-title"><Code2 size={17} /> Source Code Diffs ({activeMigration.diffs.length} file(s))</h2>
                  {activeMigration.diffs.length === 0 ? (
                    <div style={{ color: "var(--text-muted)", fontSize: 13.5 }}>
                      No source files have been modified yet. Start the migration to generate AST transformations.
                    </div>
                  ) : (
                    activeMigration.diffs.map((diff) => <DiffViewer key={diff.file_path} diff={diff} />)
                  )}
                </div>
              </>
            )}

            {wsTab === "manual_review" && (
              <div className="card">
                <h2 className="card-title"><AlertTriangle size={17} color="var(--warning)" /> Findings Isolated for Manual Review</h2>
                {activeMigration.findings.filter((f) => f.disposition === "MANUAL_REVIEW").length === 0 ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 13.5 }}>
                    No findings require manual review in this assessment.
                  </div>
                ) : (
                  activeMigration.findings
                    .filter((f) => f.disposition === "MANUAL_REVIEW")
                    .map((f) => (
                      <div key={f.finding_id} className="alert alert-warning">
                        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                          <strong className="mono">{f.file_path}:{f.line_number}</strong>
                          <span>{f.language} · {f.algorithm} · {f.operation}</span>
                        </div>
                        <div style={{ marginTop: 6 }}>{f.manual_review_reason}</div>
                        {f.ai_assistance_note && (
                          <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px solid #fde68a" }}>
                            <strong>AI Advisory Note (non-authoritative):</strong> {f.ai_assistance_note}
                          </div>
                        )}
                      </div>
                    ))
                )}
              </div>
            )}

            {wsTab === "downloads" && (
              <div className="card">
                <h2 className="card-title"><Archive size={17} /> Migrated Repository & Artifacts</h2>
                {!activeMigration.migrated_zip_ready ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 13.5 }}>
                    Run the migration workflow first to package the migrated repository ZIP, unified patch, and reports.
                  </div>
                ) : (
                  <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                    <a className="btn btn-primary" href={apiClient.downloadUrl(activeMigration.migration_id, "zip")}>
                      <Download size={15} /> Download Migrated Repository (.zip)
                    </a>
                    <a className="btn" href={apiClient.downloadUrl(activeMigration.migration_id, "patch")}>
                      <Download size={15} /> Unified Patch (.diff)
                    </a>
                    <a className="btn" href={apiClient.downloadUrl(activeMigration.migration_id, "report")}>
                      <Download size={15} /> Migration Report (.json)
                    </a>
                    <a className="btn" href={apiClient.downloadUrl(activeMigration.migration_id, "report_md")}>
                      <Download size={15} /> Migration Report (.md)
                    </a>
                    <a className="btn" href={apiClient.downloadUrl(activeMigration.migration_id, "validation")}>
                      <Download size={15} /> Validation Report (.json)
                    </a>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {nav === "history" && (
          <div>
            <div className="page-header">
              <div>
                <h1 className="page-title">Migration History</h1>
                <p className="page-subtitle">Persisted migration assessments and attempt outcomes.</p>
              </div>
            </div>
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Migration ID</th>
                      <th>Project</th>
                      <th>Created</th>
                      <th>Languages</th>
                      <th>Status</th>
                      <th>Validation</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(dashboard?.items ?? []).map((item) => (
                      <tr key={item.migration_id}>
                        <td className="mono">{item.migration_id}</td>
                        <td>{item.project_name}</td>
                        <td>{new Date(item.created_at).toLocaleString()}</td>
                        <td>{item.languages.join(", ")}</td>
                        <td><StatusBadge value={item.status} /></td>
                        <td><StatusBadge value={item.validation_status} /></td>
                        <td>
                          <button className="btn" onClick={() => openMigration(item.migration_id)} disabled={loading}>
                            Open
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {nav === "recipes" && (
          <div>
            <div className="page-header">
              <div>
                <h1 className="page-title">Versioned Migration Recipe Registry</h1>
                <p className="page-subtitle">
                  Deterministic, tested AST transformation recipes automatically matched by language, operation, and library context.
                </p>
              </div>
            </div>
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipe ID</th>
                      <th>Language</th>
                      <th>Operation</th>
                      <th>Original API</th>
                      <th>Replacement</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recipes.map((r) => (
                      <tr key={r.recipe_id}>
                        <td className="mono">
                          <strong>{r.recipe_id}</strong>
                          <div style={{ fontSize: 11, color: "var(--text-muted)" }}>v{r.version}</div>
                        </td>
                        <td>{r.language}</td>
                        <td>{r.operation}</td>
                        <td className="mono">{r.original_api}</td>
                        <td>
                          <strong>{r.replacement_algorithm}</strong>
                          <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{r.replacement_api}</div>
                        </td>
                        <td><StatusBadge value={r.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
};
export default App;
