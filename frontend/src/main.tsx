import {
  Activity,
  CheckCircle2,
  ClipboardList,
  Crosshair,
  Database,
  Download,
  FileCode,
  FileText,
  Loader2,
  Pencil,
  Play,
  Save,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { StrictMode, type ChangeEvent, type FormEvent, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, clearSession, login, logout, storedSession, UNAUTHORIZED_EVENT, type PlaybookPayload, type Session } from "./api";
import "./styles.css";
import type {
  CoverageItem,
  ElasticIntegration,
  HuntRun,
  HuntSchedule,
  HuntSession,
  MitreTechnique,
  Playbook,
  PlaybookImportResult,
} from "./types";

type StepStatus = HuntSession["steps"][number]["status"];
type SessionStatus = HuntSession["status"];

const stepStatuses: StepStatus[] = [
  "pending",
  "running",
  "evidence_found",
  "false_positive",
  "no_finding",
];
const sessionStatuses: SessionStatus[] = ["running", "completed", "archived"];

const emptyPlaybook = {
  id: 0,
  slug: "",
  title: "",
  hypothesis: "",
  severity: "medium" as Playbook["severity"],
  tactic: "",
  technique: "",
  technique_id: "",
  data_sources: "",
  expected_evidence: "",
  false_positives: "",
  response: "",
  stepsText: "Review relevant telemetry | Identify suspicious events and record context",
  queriesText: "Sigma | title: Suspicious activity",
};

const emptyScheduleForm = {
  playbook_id: 0,
  name: "",
  cron: "0 * * * *",
  timezone: "UTC",
  analyst: "Scheduled Analyst",
  scope: "Scheduled hunt scope",
  index_pattern: "",
  lookback_hours: 24,
  max_results: 50,
  enabled: true,
};

// SQLite returns naive UTC timestamps; append Z so the browser does not read them as local time.
function formatWhen(value: string | null): string {
  if (!value) return "never";
  const normalized = /(Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function App() {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [sessions, setSessions] = useState<HuntSession[]>([]);
  const [schedules, setSchedules] = useState<HuntSchedule[]>([]);
  const [scheduleRuns, setScheduleRuns] = useState<HuntRun[]>([]);
  const [selectedScheduleId, setSelectedScheduleId] = useState<number | null>(null);
  const [elasticStatus, setElasticStatus] = useState<ElasticIntegration | null>(null);
  const [scheduleForm, setScheduleForm] = useState({ ...emptyScheduleForm });
  const [coverage, setCoverage] = useState<CoverageItem[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(null);
  const [selectedPlaybookId, setSelectedPlaybookId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [stepNotes, setStepNotes] = useState<Record<number, string>>({});
  const [sessionForm, setSessionForm] = useState({
    title: "",
    analyst: "GolekThreat Analyst",
    scope: "Initial hunt scope",
    status: "running" as SessionStatus,
  });
  const [evidence, setEvidence] = useState({ title: "", note: "", artifact_ref: "" });
  const [evidenceDrafts, setEvidenceDrafts] = useState<Record<number, typeof evidence>>({});
  const [playbookForm, setPlaybookForm] = useState(emptyPlaybook);
  const [mitreFilter, setMitreFilter] = useState("");
  const [mitreCatalog, setMitreCatalog] = useState<MitreTechnique[]>([]);
  const [mitreLoading, setMitreLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [playbookData, sessionData, coverageData, scheduleData, elasticData] = await Promise.all([
        api.playbooks(),
        api.sessions(),
        api.coverage(),
        api.schedules(),
        api.elasticStatus(),
      ]);
      setPlaybooks(playbookData);
      setSessions(sessionData);
      setCoverage(coverageData);
      setSchedules(scheduleData);
      setElasticStatus(elasticData);
      setSelectedSessionId((current) => current ?? sessionData[0]?.id ?? null);
      setSelectedPlaybookId((current) => current ?? playbookData[0]?.id ?? null);
      setSelectedScheduleId((current) => current ?? scheduleData[0]?.id ?? null);
      setStepNotes(Object.fromEntries(sessionData.flatMap((session) => session.steps.map((step) => [step.id, step.notes]))));
      setEvidenceDrafts(
        Object.fromEntries(
          sessionData.flatMap((session) =>
            session.evidence.map((item) => [
              item.id,
              { title: item.title, note: item.note, artifact_ref: item.artifact_ref },
            ]),
          ),
        ),
      );
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown API error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  useEffect(() => {
    fetch("/mitreCatalog.json")
      .then((res) => res.json())
      .then((data) => setMitreCatalog(data as MitreTechnique[]))
      .catch(() => console.error("Failed to load MITRE catalog"))
      .finally(() => setMitreLoading(false));
  }, []);

  const selectedSession = useMemo(
    () => sessions.find((session) => session.id === selectedSessionId) ?? sessions[0],
    [selectedSessionId, sessions],
  );

  const selectedPlaybook = useMemo(
    () => playbooks.find((playbook) => playbook.id === selectedPlaybookId) ?? playbooks[0],
    [selectedPlaybookId, playbooks],
  );

  const selectedSchedule = useMemo(
    () => schedules.find((schedule) => schedule.id === selectedScheduleId) ?? schedules[0] ?? null,
    [selectedScheduleId, schedules],
  );

  useEffect(() => {
    if (playbooks.length && !playbooks.some((playbook) => playbook.id === scheduleForm.playbook_id)) {
      setScheduleForm((current) => ({ ...current, playbook_id: playbooks[0].id }));
    }
  }, [playbooks, scheduleForm.playbook_id]);

  useEffect(() => {
    if (selectedScheduleId == null) {
      setScheduleRuns([]);
      return;
    }
    let cancelled = false;
    api
      .runs(selectedScheduleId)
      .then((data) => {
        if (!cancelled) setScheduleRuns(data);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Could not load run history");
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScheduleId, schedules]);

  useEffect(() => {
    if (selectedSession) {
      setSessionForm({
        title: selectedSession.title,
        analyst: selectedSession.analyst,
        scope: selectedSession.scope,
        status: selectedSession.status,
      });
    }
  }, [selectedSession?.id]);

  useEffect(() => {
    if (selectedPlaybook) {
      setPlaybookForm({
        ...selectedPlaybook,
        stepsText: selectedPlaybook.steps.map((step) => `${step.title} | ${step.instruction}`).join("\n"),
        queriesText: selectedPlaybook.queries.map((query) => `${query.platform} | ${query.query}`).join("\n"),
      });
    }
  }, [selectedPlaybook?.id]);

  const criticalCount = playbooks.filter((playbook) => playbook.severity === "critical").length;
  const completedSteps = selectedSession?.steps.filter((step) => step.status !== "pending").length ?? 0;
  const runningSessions = sessions.filter((session) => session.status === "running").length;
  const completedSessions = sessions.filter((session) => session.status === "completed").length;
  const archivedSessions = sessions.filter((session) => session.status === "archived").length;
  const filteredMitreCatalog = mitreCatalog.filter((item) =>
    `${item.tactic} ${item.technique_id} ${item.technique}`.toLowerCase().includes(mitreFilter.toLowerCase()),
  );
  const selectedMitreTechnique = mitreCatalog.find((item) => item.technique_id === playbookForm.technique_id);

  const run = async (key: string, task: () => Promise<string | void>, success: string) => {
    setBusy(key);
    setNotice("");
    try {
      const result = await task();
      setNotice(typeof result === "string" ? result : success);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy("");
    }
  };

  const parseRows = (text: string) =>
    text
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [left, ...right] = line.split("|");
        return [left.trim(), right.join("|").trim()];
      });

  const playbookPayload = (): PlaybookPayload => ({
    slug: playbookForm.slug.trim(),
    title: playbookForm.title.trim(),
    hypothesis: playbookForm.hypothesis.trim(),
    severity: playbookForm.severity,
    tactic: playbookForm.tactic.trim(),
    technique: playbookForm.technique.trim(),
    technique_id: playbookForm.technique_id.trim(),
    data_sources: playbookForm.data_sources.trim(),
    expected_evidence: playbookForm.expected_evidence.trim(),
    false_positives: playbookForm.false_positives.trim(),
    response: playbookForm.response.trim(),
    steps: parseRows(playbookForm.stepsText).map(([title, instruction]) => ({ title, instruction })),
    queries: parseRows(playbookForm.queriesText).map(([platform, query]) => ({ platform, query })),
  });

  const applyMitreTechnique = (techniqueId: string) => {
    const mapping = mitreCatalog.find((item) => item.technique_id === techniqueId);
    if (!mapping) return;
    setPlaybookForm((current) => ({
      ...current,
      tactic: mapping.tactic,
      technique_id: mapping.technique_id,
      technique: mapping.technique,
      data_sources: current.data_sources || mapping.data_sources,
      expected_evidence: current.expected_evidence || mapping.expected_evidence,
      false_positives: current.false_positives || mapping.false_positives,
      response: current.response || mapping.response,
      stepsText: current.stepsText === emptyPlaybook.stepsText || !current.stepsText ? mapping.steps.join("\n") : current.stepsText,
      queriesText: current.queriesText === emptyPlaybook.queriesText || !current.queriesText ? mapping.queries.join("\n") : current.queriesText,
    }));
  };

  const saveBlob = (content: string, type: string, filename: string) => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([content], { type }));
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 0);
  };

  const yamlFilename = (slug: string) => {
    const safe = slug.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "playbook";
    return `${safe}.yaml`;
  };

  // Reports and exports need the Authorization header, so fetch them and save instead of linking.
  const downloadReport = async (sessionId: number) => {
    await run(
      "report",
      async () => saveBlob(await api.report(sessionId), "text/markdown", `golekthreat-session-${sessionId}.md`),
      "Report downloaded.",
    );
  };

  const downloadHtmlReport = async (sessionId: number) => {
    await run(
      "report-html",
      async () => saveBlob(await api.reportHtml(sessionId), "text/html", `golekthreat-session-${sessionId}.html`),
      "HTML report downloaded.",
    );
  };

  const downloadPlaybookYaml = async (playbookId: number) => {
    const slug = selectedPlaybook?.id === playbookId ? selectedPlaybook.slug : `playbook-${playbookId}`;
    await run(
      "playbook-export",
      async () => saveBlob(await api.exportPlaybook(playbookId), "application/yaml", yamlFilename(slug)),
      "Playbook exported.",
    );
  };

  const downloadPlaybooksYaml = async () => {
    await run(
      "playbooks-export-all",
      async () => saveBlob(await api.exportPlaybooks(), "application/yaml", "golekthreat-playbooks.yaml"),
      "Playbook library exported.",
    );
  };

  const importPlaybooksFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    await run(
      "playbook-import",
      async () => {
        const yaml = await file.text();
        let result: PlaybookImportResult;
        try {
          result = await api.importPlaybooks(yaml, "fail");
        } catch (err) {
          const message = err instanceof Error ? err.message : "";
          if (!message.includes("409") || !confirm("Some playbook slugs already exist. Update the existing playbooks?")) {
            throw err;
          }
          result = await api.importPlaybooks(yaml, "update");
        }
        await load();
        return `Imported ${result.created} playbook(s), updated ${result.updated}, skipped ${result.skipped}.`;
      },
      "Playbooks imported.",
    );
  };

  const savePlaybook = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    await run(
      "playbook-save",
      async () => {
        const payload = playbookPayload();
        const saved = playbookForm.id ? await api.updatePlaybook(playbookForm.id, payload) : await api.createPlaybook(payload);
        await load();
        setSelectedPlaybookId(saved.id);
      },
      playbookForm.id ? "Playbook updated." : "Playbook created.",
    );
  };

  const startSession = async () => {
    if (!selectedPlaybook) return;
    await run(
      "session-start",
      async () => {
        const session = await api.startSession(selectedPlaybook.id, sessionForm.analyst, sessionForm.scope);
        await load();
        setSelectedSessionId(session.id);
      },
      "Hunt session started.",
    );
  };

  const saveSession = async () => {
    if (!selectedSession) return;
    await run(
      "session-save",
      async () => {
        await api.updateSession(selectedSession.id, sessionForm);
        await load();
        setSelectedSessionId(selectedSession.id);
      },
      "Session updated.",
    );
  };

  const deleteSession = async () => {
    if (!selectedSession || !confirm(`Delete session "${selectedSession.title}"?`)) return;
    await run(
      "session-delete",
      async () => {
        await api.deleteSession(selectedSession.id);
        setSelectedSessionId(null);
        await load();
      },
      "Session deleted.",
    );
  };

  const updateStep = async (stepId: number, status: StepStatus) => {
    await run(
      `step-${stepId}`,
      async () => {
        await api.updateStep(stepId, status, stepNotes[stepId] ?? "");
        await load();
      },
      "Step updated.",
    );
  };

  const addEvidence = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selectedSession || !evidence.title.trim() || !evidence.note.trim()) return;
    await run(
      "evidence-add",
      async () => {
        await api.addEvidence(selectedSession.id, evidence);
        setEvidence({ title: "", note: "", artifact_ref: "" });
        await load();
        setSelectedSessionId(selectedSession.id);
      },
      "Evidence added.",
    );
  };

  const updateEvidence = async (evidenceId: number) => {
    await run(
      `evidence-${evidenceId}`,
      async () => {
        await api.updateEvidence(evidenceId, evidenceDrafts[evidenceId]);
        await load();
      },
      "Evidence updated.",
    );
  };

  const deleteEvidence = async (evidenceId: number) => {
    if (!confirm("Delete this evidence item?")) return;
    await run(
      `evidence-${evidenceId}`,
      async () => {
        await api.deleteEvidence(evidenceId);
        await load();
      },
      "Evidence deleted.",
    );
  };

  const deletePlaybook = async () => {
    if (!selectedPlaybook || !confirm(`Delete playbook "${selectedPlaybook.title}"?`)) return;
    await run(
      "playbook-delete",
      async () => {
        await api.deletePlaybook(selectedPlaybook.id);
        setSelectedPlaybookId(null);
        setPlaybookForm(emptyPlaybook);
        await load();
      },
      "Playbook deleted.",
    );
  };

  const saveSchedule = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const playbookId = scheduleForm.playbook_id || playbooks[0]?.id;
    if (!playbookId) {
      setError("Create or import a playbook before adding a schedule");
      return;
    }
    const payload = {
      playbook_id: playbookId,
      name: scheduleForm.name,
      cron: scheduleForm.cron,
      timezone: scheduleForm.timezone,
      analyst: scheduleForm.analyst,
      scope: scheduleForm.scope,
      index_pattern: scheduleForm.index_pattern.trim() || null,
      lookback_hours: Number(scheduleForm.lookback_hours),
      max_results: Number(scheduleForm.max_results),
      enabled: scheduleForm.enabled,
    };
    await run(
      "schedule-save",
      async () => {
        const created = await api.createSchedule(payload);
        setSelectedScheduleId(created.id);
        setScheduleForm((current) => ({ ...emptyScheduleForm, playbook_id: current.playbook_id }));
        await load();
        return `Schedule "${created.name}" saved; next run ${formatWhen(created.next_run_at)}`;
      },
      "Schedule saved.",
    );
  };

  const runScheduleNow = async (scheduleId: number) => {
    await run(
      `schedule-run-${scheduleId}`,
      async () => {
        const result = await api.runSchedule(scheduleId);
        setSelectedScheduleId(scheduleId);
        await load();
        if (result.session_id) {
          setSelectedSessionId(result.session_id);
          document.getElementById("session-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        return result.status === "completed"
          ? `Run #${result.id} completed: ${result.message}`
          : `Run #${result.id} failed: ${result.error}`;
      },
      "Schedule run finished.",
    );
  };

  const toggleSchedule = async (schedule: HuntSchedule) => {
    const payload = {
      playbook_id: schedule.playbook_id,
      name: schedule.name,
      cron: schedule.cron,
      timezone: schedule.timezone,
      analyst: schedule.analyst,
      scope: schedule.scope,
      index_pattern: schedule.index_pattern,
      lookback_hours: schedule.lookback_hours,
      max_results: schedule.max_results,
      enabled: !schedule.enabled,
    };
    await run(
      `schedule-toggle-${schedule.id}`,
      async () => {
        const updated = await api.updateSchedule(schedule.id, payload);
        await load();
        return updated.enabled ? `Schedule "${updated.name}" resumed.` : `Schedule "${updated.name}" paused.`;
      },
      "Schedule updated.",
    );
  };

  const removeSchedule = async (schedule: HuntSchedule) => {
    if (!confirm(`Delete schedule "${schedule.name}" and its run history?`)) return;
    await run(
      `schedule-delete-${schedule.id}`,
      async () => {
        await api.deleteSchedule(schedule.id);
        if (selectedScheduleId === schedule.id) setSelectedScheduleId(null);
        await load();
        return `Schedule "${schedule.name}" deleted; its sessions were kept.`;
      },
      "Schedule deleted.",
    );
  };

  const runDueSchedules = async () => {
    await run(
      "schedule-tick",
      async () => {
        const result = await api.tickSchedules();
        await load();
        if (result.busy) return "A scheduler tick is already running; no schedule was started.";
        if (!result.ran) return "No schedules are due right now.";
        return `Started ${result.ran} scheduled run(s).`;
      },
      "Scheduler tick finished.",
    );
  };

  const importFindingsFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || !selectedSession) return;
    await run(
      "findings-import",
      async () => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(await file.text());
        } catch {
          throw new Error("The selected file is not valid JSON.");
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("The selected file must contain one security-findings bundle object.");
        }
        const result = await api.importFindings(selectedSession.id, parsed as Record<string, unknown>);
        await load();
        setSelectedSessionId(selectedSession.id);
        return `Imported ${result.created} finding(s) as evidence from ${result.source_tool}, skipped ${result.skipped}.`;
      },
      "Findings imported.",
    );
  };

  return (
    <main>
      <header className="topbar">
        <div>
          <p className="eyebrow">GolekThreat</p>
          <h1>Threat hunt management console</h1>
        </div>
        <div className="health">
          {loading ? <Loader2 size={16} className="spin" /> : <ShieldCheck size={16} />}
          <span>{loading ? "Loading API data" : "API connected"}</span>
        </div>
      </header>

      {error && <div className="alert">API error: {error}</div>}
      {notice && <div className="notice">{notice}</div>}

      <section className="metrics">
        <Metric icon={<ClipboardList />} label="Playbooks" value={playbooks.length} />
        <Metric icon={<Crosshair />} label="Critical Hunts" value={criticalCount} />
        <Metric icon={<Activity />} label="Running Hunts" value={runningSessions} />
        <Metric icon={<Database />} label="ATT&CK Coverage" value={coverage.length} />
      </section>

      <section className="management-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <p className="eyebrow">Playbook Management</p>
              <h2>Library</h2>
            </div>
            <div className="action-row">
              <button
                type="button"
                className="button secondary inline"
                onClick={() => document.getElementById("playbook-import")?.click()}
                disabled={busy === "playbook-import"}
              >
                {busy === "playbook-import" ? <Loader2 size={16} className="spin" /> : <Upload size={16} />}
                Import YAML
              </button>
              <input
                id="playbook-import"
                type="file"
                accept=".yaml,.yml,text/yaml,application/yaml"
                style={{ display: "none" }}
                onChange={(event) => void importPlaybooksFile(event)}
              />
              <button
                type="button"
                className="button secondary inline"
                onClick={() => void downloadPlaybooksYaml()}
                disabled={!playbooks.length || busy === "playbooks-export-all"}
              >
                {busy === "playbooks-export-all" ? <Loader2 size={16} className="spin" /> : <Download size={16} />}
                Export all
              </button>
              <button className="button secondary inline" onClick={() => setPlaybookForm(emptyPlaybook)}>
                <Pencil size={16} />
                New
              </button>
            </div>
          </div>

          <div className="selector-list">
            {playbooks.map((playbook) => (
              <button
                key={playbook.id}
                className={playbook.id === selectedPlaybook?.id ? "active" : ""}
                onClick={() => setSelectedPlaybookId(playbook.id)}
              >
                <span className={`severity ${playbook.severity}`}>{playbook.severity}</span>
                <strong>{playbook.title}</strong>
                <small>{playbook.technique_id}</small>
              </button>
            ))}
          </div>

          <form className="form-grid" onSubmit={(event) => void savePlaybook(event)}>
            <input value={playbookForm.slug} onChange={(event) => setPlaybookForm((current) => ({ ...current, slug: event.target.value }))} placeholder="Slug" required />
            <input value={playbookForm.title} onChange={(event) => setPlaybookForm((current) => ({ ...current, title: event.target.value }))} placeholder="Title" required />
            <select value={playbookForm.severity} onChange={(event) => setPlaybookForm((current) => ({ ...current, severity: event.target.value as Playbook["severity"] }))}>
              {["low", "medium", "high", "critical"].map((severity) => (
                <option key={severity} value={severity}>{severity}</option>
              ))}
            </select>
            <div className="mitre-picker">
              <div className="search-field">
                <Search size={16} />
                <input value={mitreFilter} onChange={(event) => setMitreFilter(event.target.value)} placeholder="Search MITRE tactic or technique" />
              </div>
              <select value={playbookForm.technique_id} onChange={(event) => applyMitreTechnique(event.target.value)} required disabled={mitreLoading}>
                <option value="">{mitreLoading ? "Loading MITRE catalog..." : "Select ATT&CK technique"}</option>
                {playbookForm.technique_id && !filteredMitreCatalog.some((item) => item.technique_id === playbookForm.technique_id) && (
                  <option value={playbookForm.technique_id}>
                    {playbookForm.technique_id} - {playbookForm.technique} ({playbookForm.tactic})
                  </option>
                )}
                {filteredMitreCatalog.map((item) => (
                  <option key={item.technique_id} value={item.technique_id}>
                    {item.technique_id} - {item.technique} ({item.tactic})
                  </option>
                ))}
              </select>
              <div className="mapping-preview">
                <span>{playbookForm.tactic || "No tactic selected"}</span>
                <strong>{playbookForm.technique_id || "Technique ID"}</strong>
                <p>{playbookForm.technique || "Select a MITRE ATT&CK technique to auto-fill the mapping and hunting helper fields."}</p>
                <small>{filteredMitreCatalog.length} ATT&CK techniques match the current filter.</small>
                {selectedMitreTechnique && (
                  <a href={selectedMitreTechnique.url} target="_blank" rel="noreferrer">
                    Open MITRE reference
                  </a>
                )}
              </div>
            </div>
            <textarea value={playbookForm.hypothesis} onChange={(event) => setPlaybookForm((current) => ({ ...current, hypothesis: event.target.value }))} placeholder="Hypothesis" required />
            <textarea value={playbookForm.data_sources} onChange={(event) => setPlaybookForm((current) => ({ ...current, data_sources: event.target.value }))} placeholder="Data sources" required />
            <textarea value={playbookForm.expected_evidence} onChange={(event) => setPlaybookForm((current) => ({ ...current, expected_evidence: event.target.value }))} placeholder="Expected evidence" required />
            <textarea value={playbookForm.false_positives} onChange={(event) => setPlaybookForm((current) => ({ ...current, false_positives: event.target.value }))} placeholder="False positives" required />
            <textarea value={playbookForm.response} onChange={(event) => setPlaybookForm((current) => ({ ...current, response: event.target.value }))} placeholder="Response recommendation" required />
            <textarea value={playbookForm.stepsText} onChange={(event) => setPlaybookForm((current) => ({ ...current, stepsText: event.target.value }))} placeholder="Steps: Title | Instruction" required />
            <textarea value={playbookForm.queriesText} onChange={(event) => setPlaybookForm((current) => ({ ...current, queriesText: event.target.value }))} placeholder="Queries: Platform | Query" />
            <div className="action-row">
              <button className="button inline" disabled={busy === "playbook-save"}>
                {busy === "playbook-save" ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
                Save playbook
              </button>
              {playbookForm.id > 0 && (
                <button
                  type="button"
                  className="button secondary inline"
                  onClick={() => void downloadPlaybookYaml(playbookForm.id)}
                  disabled={busy === "playbook-export"}
                >
                  {busy === "playbook-export" ? <Loader2 size={16} className="spin" /> : <Download size={16} />}
                  Export YAML
                </button>
              )}
              {playbookForm.id > 0 && (
                <button type="button" className="button danger inline" onClick={() => void deletePlaybook()} disabled={busy === "playbook-delete"}>
                  <Trash2 size={16} />
                  Delete
                </button>
              )}
            </div>
          </form>
        </section>

        <section className="panel" id="session-panel">
          <div className="panel-header">
            <div>
              <p className="eyebrow">Session Management</p>
              <h2>Hunts</h2>
            </div>
            <button className="button secondary inline" onClick={() => void startSession()} disabled={!selectedPlaybook || busy === "session-start"}>
              {busy === "session-start" ? <Loader2 size={16} className="spin" /> : <Play size={16} />}
              Start
            </button>
          </div>

          <div className="session-tabs" aria-label="Hunt sessions">
            {sessions.length === 0 && <p className="muted">No sessions yet.</p>}
            {sessions.map((session) => (
              <button key={session.id} className={session.id === selectedSession?.id ? "active" : ""} onClick={() => setSelectedSessionId(session.id)}>
                {session.playbook.technique_id}
                <span>{session.status}</span>
              </button>
            ))}
          </div>

          <div className="task-summary">
            <div>
              <strong>{runningSessions}</strong>
              <span>running</span>
            </div>
            <div>
              <strong>{completedSessions}</strong>
              <span>completed</span>
            </div>
            <div>
              <strong>{archivedSessions}</strong>
              <span>archived</span>
            </div>
          </div>

          <div className="task-list">
            {sessions.length === 0 && <div className="empty-state">No hunt tasks yet. Select a playbook and start a session.</div>}
            {sessions.map((session) => {
              const done = session.steps.filter((step) => step.status !== "pending").length;
              const progress = session.steps.length ? Math.round((done / session.steps.length) * 100) : 0;
              return (
                <button
                  key={session.id}
                  className={session.id === selectedSession?.id ? "task-card active" : "task-card"}
                  onClick={() => setSelectedSessionId(session.id)}
                >
                  <div>
                    <span className={`task-status ${session.status}`}>{session.status}</span>
                    <strong>{session.title}</strong>
                    <small>{session.analyst} | {session.scope}</small>
                  </div>
                  <div className="task-meta">
                    <span>{session.playbook.technique_id}</span>
                    <b>{progress}%</b>
                  </div>
                </button>
              );
            })}
          </div>

          <div className="session-editor">
            <input value={sessionForm.analyst} onChange={(event) => setSessionForm((current) => ({ ...current, analyst: event.target.value }))} placeholder="Analyst" />
            <input value={sessionForm.scope} onChange={(event) => setSessionForm((current) => ({ ...current, scope: event.target.value }))} placeholder="Scope" />
            {selectedSession && (
              <>
                <input value={sessionForm.title} onChange={(event) => setSessionForm((current) => ({ ...current, title: event.target.value }))} placeholder="Session title" />
                <select value={sessionForm.status} onChange={(event) => setSessionForm((current) => ({ ...current, status: event.target.value as SessionStatus }))}>
                  {sessionStatuses.map((status) => (
                    <option key={status} value={status}>{status}</option>
                  ))}
                </select>
                <button className="button inline" onClick={() => void saveSession()} disabled={busy === "session-save"}>
                  <Save size={16} />
                  Save session
                </button>
                <button className="button danger inline" onClick={() => void deleteSession()} disabled={busy === "session-delete"}>
                  <Trash2 size={16} />
                  Delete session
                </button>
              </>
            )}
          </div>

          {selectedSession ? (
            <>
              <div className="session-summary">
                <div>
                  <h3>{selectedSession.title}</h3>
                  <p>{selectedSession.playbook.technique} across {selectedSession.playbook.data_sources}</p>
                </div>
                <div className="progress">
                  <strong>{completedSteps}/{selectedSession.steps.length}</strong>
                  <span>steps touched</span>
                </div>
                <div className="action-row">
                  <button type="button" className="button secondary inline" onClick={() => void downloadReport(selectedSession.id)} disabled={busy === "report"}>
                    {busy === "report" ? <Loader2 size={16} className="spin" /> : <FileText size={16} />}
                    Markdown
                  </button>
                  <button type="button" className="button secondary inline" onClick={() => void downloadHtmlReport(selectedSession.id)} disabled={busy === "report-html"}>
                    {busy === "report-html" ? <Loader2 size={16} className="spin" /> : <FileCode size={16} />}
                    HTML
                  </button>
                </div>
              </div>

              <div className="step-list">
                {selectedSession.steps.map((step) => (
                  <article className="step" key={step.id}>
                    <div className="step-title">
                      <CheckCircle2 size={18} />
                      <div>
                        <span>Step {step.position}</span>
                        <h3>{step.title}</h3>
                        <p>{step.instruction}</p>
                      </div>
                    </div>
                    <div className="step-controls">
                      <select value={step.status} onChange={(event) => void updateStep(step.id, event.target.value as StepStatus)}>
                        {stepStatuses.map((status) => (
                          <option value={status} key={status}>{status.replace("_", " ")}</option>
                        ))}
                      </select>
                      <input value={stepNotes[step.id] ?? ""} onChange={(event) => setStepNotes((current) => ({ ...current, [step.id]: event.target.value }))} placeholder="Analyst notes" />
                      <button className="icon-button" onClick={() => void updateStep(step.id, step.status)} disabled={busy === `step-${step.id}`} title="Save notes">
                        {busy === `step-${step.id}` ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
                      </button>
                    </div>
                  </article>
                ))}
              </div>

              <div className="evidence-grid">
                <form className="evidence-form" onSubmit={(event) => void addEvidence(event)}>
                  <h3>Add evidence</h3>
                  <input value={evidence.title} onChange={(event) => setEvidence((current) => ({ ...current, title: event.target.value }))} placeholder="Evidence title" />
                  <textarea value={evidence.note} onChange={(event) => setEvidence((current) => ({ ...current, note: event.target.value }))} placeholder="Finding, context, and analyst judgement" />
                  <input value={evidence.artifact_ref} onChange={(event) => setEvidence((current) => ({ ...current, artifact_ref: event.target.value }))} placeholder="Artifact reference" />
                  <button className="button" disabled={busy === "evidence-add" || !evidence.title.trim() || !evidence.note.trim()}>
                    {busy === "evidence-add" ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
                    Save evidence
                  </button>
                  <button
                    type="button"
                    className="button secondary inline"
                    onClick={() => document.getElementById("findings-import")?.click()}
                    disabled={busy === "findings-import"}
                  >
                    {busy === "findings-import" ? <Loader2 size={16} className="spin" /> : <Upload size={16} />}
                    Import findings bundle
                  </button>
                  <input
                    id="findings-import"
                    type="file"
                    accept=".json,application/json"
                    style={{ display: "none" }}
                    onChange={(event) => void importFindingsFile(event)}
                  />
                </form>
                <div className="evidence-list">
                  <h3>Evidence log</h3>
                  {selectedSession.evidence.length === 0 && <p className="muted">No evidence recorded.</p>}
                  {selectedSession.evidence.map((item) => (
                    <article key={item.id}>
                      <input value={evidenceDrafts[item.id]?.title ?? ""} onChange={(event) => setEvidenceDrafts((current) => ({ ...current, [item.id]: { ...current[item.id], title: event.target.value } }))} />
                      <textarea value={evidenceDrafts[item.id]?.note ?? ""} onChange={(event) => setEvidenceDrafts((current) => ({ ...current, [item.id]: { ...current[item.id], note: event.target.value } }))} />
                      <input value={evidenceDrafts[item.id]?.artifact_ref ?? ""} onChange={(event) => setEvidenceDrafts((current) => ({ ...current, [item.id]: { ...current[item.id], artifact_ref: event.target.value } }))} placeholder="Artifact reference" />
                      <div className="action-row">
                        <button className="button inline" onClick={() => void updateEvidence(item.id)} disabled={busy === `evidence-${item.id}`}>
                          <Save size={16} />
                          Save
                        </button>
                        <button className="button danger inline" onClick={() => void deleteEvidence(item.id)} disabled={busy === `evidence-${item.id}`}>
                          <Trash2 size={16} />
                          Delete
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div className="empty-state">Start a playbook to create the first hunt session.</div>
          )}
        </section>
      </section>

      <section className="panel schedule-panel" id="schedules">
        <div className="panel-header">
          <div>
            <p className="eyebrow">Automation</p>
            <h2>Scheduled hunts</h2>
          </div>
          <div className="action-row">
            <span className="muted">
              {elasticStatus?.configured
                ? `Elasticsearch: ${elasticStatus.endpoint ?? "misconfigured"} (${elasticStatus.default_index})`
                : "Elasticsearch not configured"}
            </span>
            <button
              type="button"
              className="button secondary inline"
              onClick={() => void runDueSchedules()}
              disabled={busy === "schedule-tick"}
            >
              {busy === "schedule-tick" ? <Loader2 size={16} className="spin" /> : <Play size={16} />}
              Run due now
            </button>
          </div>
        </div>
        {elasticStatus?.error && <div className="alert">Elasticsearch configuration: {elasticStatus.error}</div>}

        <div className="schedule-list">
          {schedules.length === 0 && (
            <div className="empty-state">
              No schedules yet. Pick a playbook below; queries with the Elastic platform will run and become evidence.
            </div>
          )}
          {schedules.map((schedule) => (
            <article
              key={schedule.id}
              className={schedule.id === selectedSchedule?.id ? "schedule-item active" : "schedule-item"}
              onClick={() => setSelectedScheduleId(schedule.id)}
            >
              <div>
                <span className={`task-status ${schedule.enabled ? "completed" : "archived"}`}>
                  {schedule.enabled ? "enabled" : "paused"}
                </span>
                <strong>{schedule.name}</strong>
                <small>
                  {schedule.playbook.title} | {schedule.cron} ({schedule.timezone})
                </small>
              </div>
              <div className="schedule-meta">
                <span>Next: {formatWhen(schedule.next_run_at)}</span>
                <span>Last: {formatWhen(schedule.last_run_at)}</span>
                <span>
                  {schedule.lookback_hours}h lookback | max {schedule.max_results}
                </span>
              </div>
              <div className="action-row">
                <button
                  type="button"
                  className="button secondary inline"
                  onClick={(event) => {
                    event.stopPropagation();
                    void runScheduleNow(schedule.id);
                  }}
                  disabled={busy === `schedule-run-${schedule.id}`}
                >
                  {busy === `schedule-run-${schedule.id}` ? <Loader2 size={16} className="spin" /> : <Play size={16} />}
                  Run now
                </button>
                <button
                  type="button"
                  className="button secondary inline"
                  onClick={(event) => {
                    event.stopPropagation();
                    void toggleSchedule(schedule);
                  }}
                  disabled={busy === `schedule-toggle-${schedule.id}`}
                >
                  {schedule.enabled ? "Pause" : "Resume"}
                </button>
                <button
                  type="button"
                  className="button danger inline"
                  onClick={(event) => {
                    event.stopPropagation();
                    void removeSchedule(schedule);
                  }}
                  disabled={busy === `schedule-delete-${schedule.id}`}
                >
                  <Trash2 size={16} />
                  Delete
                </button>
              </div>
            </article>
          ))}
        </div>

        <form className="form-grid schedule-form" onSubmit={(event) => void saveSchedule(event)}>
          <select
            value={scheduleForm.playbook_id}
            onChange={(event) => setScheduleForm((current) => ({ ...current, playbook_id: Number(event.target.value) }))}
            required
          >
            {playbooks.map((playbook) => (
              <option key={playbook.id} value={playbook.id}>
                {playbook.title}
              </option>
            ))}
          </select>
          <input
            value={scheduleForm.name}
            onChange={(event) => setScheduleForm((current) => ({ ...current, name: event.target.value }))}
            placeholder="Schedule name"
            required
          />
          <input
            value={scheduleForm.cron}
            onChange={(event) => setScheduleForm((current) => ({ ...current, cron: event.target.value }))}
            placeholder="Cron, e.g. 0 * * * *"
            required
          />
          <input
            value={scheduleForm.timezone}
            onChange={(event) => setScheduleForm((current) => ({ ...current, timezone: event.target.value }))}
            placeholder="Timezone: UTC or +07:00"
            required
          />
          <input
            value={scheduleForm.index_pattern}
            onChange={(event) => setScheduleForm((current) => ({ ...current, index_pattern: event.target.value }))}
            placeholder="Index pattern (optional)"
          />
          <input
            type="number"
            min={1}
            max={720}
            value={scheduleForm.lookback_hours}
            onChange={(event) => setScheduleForm((current) => ({ ...current, lookback_hours: Number(event.target.value) }))}
            placeholder="Lookback hours"
            required
          />
          <input
            type="number"
            min={1}
            max={1000}
            value={scheduleForm.max_results}
            onChange={(event) => setScheduleForm((current) => ({ ...current, max_results: Number(event.target.value) }))}
            placeholder="Max results per run"
            required
          />
          <input
            value={scheduleForm.analyst}
            onChange={(event) => setScheduleForm((current) => ({ ...current, analyst: event.target.value }))}
            placeholder="Analyst"
          />
          <input
            value={scheduleForm.scope}
            onChange={(event) => setScheduleForm((current) => ({ ...current, scope: event.target.value }))}
            placeholder="Scope"
          />
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={scheduleForm.enabled}
              onChange={(event) => setScheduleForm((current) => ({ ...current, enabled: event.target.checked }))}
            />
            Enabled
          </label>
          <div className="action-row">
            <button className="button inline" disabled={busy === "schedule-save" || !playbooks.length}>
              {busy === "schedule-save" ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
              Create schedule
            </button>
          </div>
        </form>

        {selectedSchedule && (
          <>
            <div className="panel-header schedule-history-head">
              <div>
                <p className="eyebrow">Run history</p>
                <h3>{selectedSchedule.name}</h3>
              </div>
            </div>
            <div className="run-list">
              {scheduleRuns.length === 0 && <p className="muted">No runs yet for this schedule.</p>}
              {scheduleRuns.map((item) => (
                <article key={item.id} className={`run-item ${item.status}`}>
                  <div className="run-head">
                    <span className={`task-status ${item.status}`}>{item.status}</span>
                    <strong>Run #{item.id}</strong>
                    <small>
                      {item.trigger} | {formatWhen(item.started_at)} | queries {item.queries_executed} | matched{" "}
                      {item.matched_total} | evidence {item.evidence_created}
                    </small>
                  </div>
                  {(item.error || item.message) && (
                    <p>{item.error ? `Error: ${item.error}` : item.message}</p>
                  )}
                  {item.session_id && (
                    <button
                      type="button"
                      className="button secondary inline"
                      onClick={() => {
                        setSelectedSessionId(item.session_id as number);
                        document.getElementById("session-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
                      }}
                    >
                      Open session
                    </button>
                  )}
                </article>
              ))}
            </div>
          </>
        )}
      </section>

      <section className="coverage-panel">
        <div className="panel-header">
          <div>
            <p className="eyebrow">ATT&CK Coverage</p>
            <h2>Library coverage</h2>
          </div>
        </div>
        <div className="coverage-table">
          {coverage.map((item) => (
            <div key={`${item.technique_id}-${item.tactic}`}>
              <span>{item.tactic}</span>
              <strong>{item.technique_id}</strong>
              <p>{item.technique}</p>
              <em>{item.playbook_count} playbook</em>
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: number }) {
  return (
    <div className="metric">
      {icon}
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function SignIn({ onSignedIn }: { onSignedIn: (session: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSignedIn(await login(username.trim(), password));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="signin">
      <form onSubmit={submit}>
        <h1>
          <ShieldCheck size={22} /> GolekThreat
        </h1>
        <p>Sign in with the account an admin created for you.</p>
        <label>
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required />
        </label>
        <label>
          Password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        {error && <p className="error">{error}</p>}
        <button type="submit" disabled={busy}>
          {busy ? <Loader2 size={16} className="spin" /> : "Sign in"}
        </button>
      </form>
    </main>
  );
}

function Root() {
  const [session, setSession] = useState<Session | null>(() => storedSession());

  useEffect(() => {
    const expire = () => setSession(null);
    window.addEventListener(UNAUTHORIZED_EVENT, expire);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, expire);
  }, []);

  if (!session) {
    return <SignIn onSignedIn={setSession} />;
  }
  const signOut = async () => {
    await logout();
    clearSession();
    setSession(null);
  };
  return (
    <>
      <div className="session-bar">
        <span>
          Signed in as <strong>{session.username}</strong> ({session.role})
        </span>
        <button type="button" onClick={() => void signOut()}>
          Sign out
        </button>
      </div>
      <App />
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
