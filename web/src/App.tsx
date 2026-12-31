import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  ClipboardCheck,
  Download,
  GitBranch,
  History,
  KeyRound,
  Lock,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
  Webhook,
  XCircle,
} from 'lucide-react';
import { RelationGraph } from './components/RelationGraph';
import type {
  AdvisorReport,
  AuditEntry,
  CheckResponse,
  ConsistencyProbeResult,
  ExpandNode,
  OutboxResponse,
  OverviewData,
  PolicyDiffReport,
  PolicyEvalReport,
  PolicySchema,
  ProofNode,
  SchemaRecord,
  SubjectMatch,
  TupleItem,
} from './types';

type Tab = 'debugger' | 'graph' | 'tuples' | 'diff' | 'advisor' | 'evals' | 'outbox' | 'explorer' | 'audit';

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `HTTP ${res.status}`);
  }
  return data as T;
}

const PRESET_CHECKS = [
  { label: 'Carol Denied (Exclusion)', tenant_id: 'acme', object: 'doc:board-deck', relation: 'viewer', subject: 'user:carol' },
  { label: 'Dave Caveat (MFA+CIDR)', tenant_id: 'acme', object: 'doc:board-deck', relation: 'viewer', subject: 'user:dave' },
  { label: 'Bob Inherits (Arrow)', tenant_id: 'acme', object: 'doc:patient-cohort-a', relation: 'viewer', subject: 'user:bob' },
  { label: 'Cycle Safety (Loop A↔B)', tenant_id: 'acme', object: 'group:loop-a', relation: 'member', subject: 'user:nobody' },
  { label: 'Cross-Tenant (Eve → Acme)', tenant_id: 'acme', object: 'doc:board-deck', relation: 'viewer', subject: 'user:eve' },
];

export default function App() {
  const [tab, setTab] = useState<Tab>('debugger');
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [tuples, setTuples] = useState<TupleItem[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [promText, setPromText] = useState('');
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);

  // Debugger state
  const [tenant, setTenant] = useState('acme');
  const [object, setObject] = useState('doc:board-deck');
  const [relation, setRelation] = useState('viewer');
  const [subject, setSubject] = useState('user:carol');
  const [atZookie, setAtZookie] = useState('');
  const [mfaVerified, setMfaVerified] = useState(true);
  const [clientIP, setClientIP] = useState('10.24.1.9');
  const [clearance, setClearance] = useState(4);
  const [checkRes, setCheckRes] = useState<CheckResponse | null>(null);
  const [advisor, setAdvisor] = useState<AdvisorReport | null>(null);
  const [probe, setProbe] = useState<ConsistencyProbeResult | null>(null);

  // Tuples state
  const [tupleFilter, setTupleFilter] = useState('');
  const [newObj, setNewObj] = useState('doc:board-deck');
  const [newRel, setNewRel] = useState('viewer');
  const [newSub, setNewSub] = useState('user:dave');
  const [txObj, setTxObj] = useState('doc:board-deck');
  const [txFromSub, setTxFromSub] = useState('user:alice');
  const [txToSub, setTxToSub] = useState('user:bob');
  const [txExpectedZookie, setTxExpectedZookie] = useState('');

  // Shadow diff & schema history state
  const [candidateJSON, setCandidateJSON] = useState('');
  const [diffReport, setDiffReport] = useState<PolicyDiffReport | null>(null);
  const [schemas, setSchemas] = useState<SchemaRecord[]>([]);

  // Policy Evals & SIEM Outbox state
  const [evals, setEvals] = useState<PolicyEvalReport | null>(null);
  const [outbox, setOutbox] = useState<OutboxResponse | null>(null);

  // Explorer state
  const [listSub, setListSub] = useState('user:bob');
  const [listRel, setListRel] = useState('viewer');
  const [listNS, setListNS] = useState('doc');
  const [listObjLimit, setListObjLimit] = useState(50);
  const [listObjCursor, setListObjCursor] = useState('');
  const [listObjTotal, setListObjTotal] = useState(0);
  const [listedObjects, setListedObjects] = useState<string[] | null>(null);
  const [subObj, setSubObj] = useState('doc:board-deck');
  const [subRel, setSubRel] = useState('viewer');
  const [subType, setSubType] = useState('user');
  const [subCursor, setSubCursor] = useState('');
  const [listedSubjects, setListedSubjects] = useState<SubjectMatch[] | null>(null);
  const [expandObj, setExpandObj] = useState('doc:board-deck');
  const [expandRel, setExpandRel] = useState('viewer');
  const [expandTree, setExpandTree] = useState<ExpandNode | null>(null);

  const flash = useCallback((kind: 'ok' | 'err', msg: string) => {
    setToast({ kind, msg });
    window.setTimeout(() => setToast((p) => (p?.msg === msg ? null : p)), 5000);
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [ov, tp, au, adv, sc, ev, ob] = await Promise.all([
        api<OverviewData>('/api/overview'),
        api<{ items: TupleItem[] }>(`/api/tuples${tupleFilter ? `?tenant_id=${encodeURIComponent(tupleFilter)}` : ''}`),
        api<{ items: AuditEntry[] }>('/api/audit'),
        api<AdvisorReport>(`/api/advisor?tenant_id=${encodeURIComponent(tenant)}`),
        api<{ items: SchemaRecord[] }>('/api/schemas'),
        api<PolicyEvalReport>('/api/v1/evals'),
        api<OutboxResponse>('/api/outbox'),
      ]);
      setOverview(ov);
      setTuples(tp.items ?? []);
      setAudit(au.items ?? []);
      setAdvisor(adv);
      setSchemas(sc.items ?? []);
      setEvals(ev);
      setOutbox(ob);
      setTxExpectedZookie((prev) => prev || ov.zookie);
      if (!candidateJSON && ov.active_schema?.schema) {
        setCandidateJSON(JSON.stringify(ov.active_schema.schema, null, 2));
      }
      const mr = await fetch('/metrics');
      if (mr.ok) setPromText(await mr.text());
    } catch (err) {
      flash('err', err instanceof Error ? err.message : 'Failed to load policy plane');
    }
  }, [tupleFilter, tenant, candidateJSON, flash]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const runCheck = useCallback(
    async (override?: { tenant_id: string; object: string; relation: string; subject: string }) => {
      setBusy(true);
      try {
        const res = await api<CheckResponse>('/api/v1/check', {
          method: 'POST',
          body: JSON.stringify({
            tenant_id: override?.tenant_id ?? tenant,
            object: override?.object ?? object,
            relation: override?.relation ?? relation,
            subject: override?.subject ?? subject,
            context: {
              mfa_verified: mfaVerified,
              client_ip: clientIP.trim(),
              clearance,
            },
            at_zookie: atZookie.trim() || undefined,
            explain: true,
          }),
        });
        setCheckRes(res);
        void refresh();
      } catch (err) {
        flash('err', err instanceof Error ? err.message : 'Check failed');
      } finally {
        setBusy(false);
      }
    },
    [tenant, object, relation, subject, mfaVerified, clientIP, clearance, atZookie, flash, refresh],
  );

  // Run initial Carol exclusion proof automatically so first view pops immediately.
  useEffect(() => {
    if (overview && !checkRes) {
      void runCheck(PRESET_CHECKS[0]);
    }
  }, [overview, checkRes, runCheck]);

  const applyDiffPreset = (kind: 'unban' | 'no-arrow' | 'unembargo') => {
    if (!overview?.active_schema?.schema) return;
    const copy: PolicySchema = JSON.parse(JSON.stringify(overview.active_schema.schema));
    if (kind === 'unban') {
      copy.name = 'remove-doc-ban-exclusion';
      copy.namespaces.doc.relations.viewer = {
        kind: 'union',
        children: [
          { kind: 'direct' },
          { kind: 'computed', relation: 'editor' },
          { kind: 'arrow', tupleset: 'parent', computed_relation: 'viewer' },
        ],
      };
    } else if (kind === 'no-arrow') {
      copy.name = 'disable-folder-inheritance';
      copy.namespaces.doc.relations.viewer = {
        kind: 'exclusion',
        base: { kind: 'union', children: [{ kind: 'direct' }, { kind: 'computed', relation: 'editor' }] },
        subtract: { kind: 'computed', relation: 'banned' },
      };
    } else {
      copy.name = 'remove-dataset-embargo';
      copy.namespaces.dataset.relations.reader = {
        kind: 'union',
        children: [
          { kind: 'direct' },
          { kind: 'computed', relation: 'exporter' },
          { kind: 'arrow', tupleset: 'parent', computed_relation: 'viewer' },
        ],
      };
    }
    setCandidateJSON(JSON.stringify(copy, null, 2));
  };

  const runDiff = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(candidateJSON) as PolicySchema;
      const report = await api<PolicyDiffReport>('/api/policies/diff', {
        method: 'POST',
        body: JSON.stringify({ tenant_id: tenant, candidate_schema: parsed }),
      });
      setDiffReport(report);
      flash('ok', `Simulated ${report.total_evaluated} edges: +${report.granted_count} granted, −${report.revoked_count} revoked.`);
    } catch (err) {
      flash('err', err instanceof Error ? err.message : 'Policy diff failed');
    } finally {
      setBusy(false);
    }
  };

  const publishSchema = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(candidateJSON) as PolicySchema;
      const res = await api<{ zookie: string; schema: { version: number } }>('/api/schemas', {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      flash('ok', `Published schema v${res.schema.version} at ${res.zookie}.`);
      setDiffReport(null);
      await refresh();
    } catch (err) {
      flash('err', err instanceof Error ? err.message : 'Schema publish failed');
    } finally {
      setBusy(false);
    }
  };

  const cacheHits = overview?.cache.hits ?? 0;
  const cacheMisses = overview?.cache.misses ?? 0;
  const hitRate = cacheHits + cacheMisses > 0 ? Math.round((cacheHits / (cacheHits + cacheMisses)) * 100) : 0;

  return (
    <div className="mx-auto min-h-screen max-w-[1380px] px-5 py-6 text-slate-100">
      {/* Header */}
      <header className="mb-5 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-white">Zanzibar Policy Plane</h1>
            <p className="text-xs text-slate-400">
              ReBAC relation graph · Zookie MVCC consistency · Explain-deny proofs · Shadow blast-radius diff
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300">
            {overview?.zookie ?? 'zk-1'}
          </span>
          <span className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 font-mono text-xs text-slate-300">
            v{overview?.version ?? '3.0.0'} · schema v{overview?.active_schema?.version ?? 1} · {overview?.db_dialect ?? 'sqlite'}
          </span>
          <button
            type="button"
            onClick={() => void refresh()}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </header>

      {toast && (
        <div
          className={`mb-4 flex items-center gap-2 rounded-xl border px-4 py-2 text-xs ${
            toast.kind === 'ok'
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
              : 'border-rose-500/30 bg-rose-500/10 text-rose-200'
          }`}
        >
          {toast.kind === 'ok' ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
          {toast.msg}
        </div>
      )}

      {/* KPI Strip */}
      <section className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-6">
        <Kpi label="Active Tuples" value={String(overview?.tuple_count ?? 0)} sub={`${overview?.tenants?.length ?? 0} isolated tenants`} />
        <Kpi label="Zookie Revision" value={overview?.zookie ?? 'zk-1'} sub="MVCC snapshot token" accent="text-cyan-300" />
        <Kpi label="Checks Allowed" value={String(overview?.cache.checks_allow ?? 0)} sub="evaluated" accent="text-emerald-300" />
        <Kpi label="Checks Denied" value={String(overview?.cache.checks_deny ?? 0)} sub="exclusions + missing" accent="text-rose-300" />
        <Kpi label="Cache Hit Rate" value={`${hitRate}%`} sub={`${overview?.cache.entries ?? 0} cached entries`} accent="text-amber-300" />
        <Kpi label="Cycles Halted" value={String(overview?.cache.cycles_caught ?? 0)} sub="infinite-loop guards" accent="text-sky-300" />
      </section>

      {/* Tabs */}
      <nav role="tablist" className="mb-5 flex gap-1 overflow-x-auto rounded-xl border border-slate-800/80 bg-slate-900/60 p-1">
        {(
          [
            ['debugger', 'Debugger', ShieldCheck],
            ['graph', 'Graph', Network],
            ['tuples', `Tuples (${tuples.length})`, Lock],
            ['diff', 'Policy Diff', GitBranch],
            ['advisor', `Advisor (${advisor?.findings.length ?? 0})`, AlertTriangle],
            ['evals', `Evals (${evals ? `${evals.passed_cases}/${evals.total_cases}` : '12'})`, ClipboardCheck],
            ['outbox', `SIEM Outbox (${outbox?.counts.pending ?? 0})`, Webhook],
            ['explorer', 'Explore', Search],
            ['audit', `Audit (${audit.length})`, History],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            role="tab"
            type="button"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`inline-flex cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-2 text-[11.5px] font-medium transition ${
              tab === id ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-500/30' : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </nav>

      {/* 1. Access Debugger */}
      {tab === 'debugger' && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5 lg:col-span-5">
            <div>
              <h2 className="text-sm font-semibold text-white">Permission Check Workbench</h2>
              <p className="text-xs text-slate-400">Evaluate Zanzibar rewrite rules with cycle safety, Zookie snapshots, and proof traces.</p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {PRESET_CHECKS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => {
                    setTenant(p.tenant_id);
                    setObject(p.object);
                    setRelation(p.relation);
                    setSubject(p.subject);
                    setAtZookie('');
                    void runCheck(p);
                  }}
                  className="cursor-pointer rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200"
                >
                  {p.label}
                </button>
              ))}
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <Field label="Tenant ID" value={tenant} onChange={setTenant} />
              <Field label="Subject" value={subject} onChange={setSubject} />
              <Field label="Object" value={object} onChange={setObject} />
              <Field label="Relation" value={relation} onChange={setRelation} />
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-2.5">
              <div className="text-[11px] font-medium text-amber-200">Request Context (ABAC Caveat Predicates)</div>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <Field label="client_ip (CIDR check)" value={clientIP} onChange={setClientIP} />
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-400">clearance ({clearance}/5)</span>
                  <input type="range" min={1} max={5} value={clearance} onChange={(e) => setClearance(Number(e.target.value))} className="w-full accent-amber-400" />
                </label>
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input type="checkbox" checked={mfaVerified} onChange={(e) => setMfaVerified(e.target.checked)} className="accent-emerald-500" />
                <span><span className="font-mono">mfa_verified</span> (fail-closed if unchecked)</span>
              </label>
            </div>
            <Field label="Historical At-Zookie (optional, e.g. zk-12)" value={atZookie} onChange={setAtZookie} />
            <button
              type="button"
              disabled={busy}
              onClick={() => void runCheck()}
              className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" /> Evaluate Check (with Proof Trace)
            </button>
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5 lg:col-span-7">
            {!checkRes ? (
              <div className="p-8 text-center text-xs text-slate-400">Run a permission check to inspect the recursive Zanzibar proof tree.</div>
            ) : (
              <>
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 ${
                    checkRes.allowed ? 'border-emerald-500/40 bg-emerald-500/10' : 'border-rose-500/40 bg-rose-500/10'
                  }`}
                >
                  <div className="flex items-center gap-3">
                    {checkRes.allowed ? (
                      <ShieldCheck className="h-7 w-7 text-emerald-300" />
                    ) : (
                      <ShieldAlert className="h-7 w-7 text-rose-300" />
                    )}
                    <div>
                      <div className={`font-mono text-base font-bold ${checkRes.allowed ? 'text-emerald-200' : 'text-rose-200'}`}>
                        {checkRes.allowed ? 'ALLOW' : 'DENY'}
                      </div>
                      <div className="font-mono text-[11px] text-slate-300">
                        [{checkRes.tenant_id}] {checkRes.object}#{checkRes.relation}@{checkRes.subject}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 font-mono text-[10px]">
                    <span className="rounded bg-slate-950/80 px-2 py-1 text-cyan-300">{checkRes.zookie}</span>
                    <span className="rounded bg-slate-950/80 px-2 py-1 text-slate-300">{checkRes.latency_micros} µs</span>
                    {checkRes.cycle_detected && (
                      <span className="rounded bg-amber-500/20 px-2 py-1 text-amber-200">cycle halted</span>
                    )}
                  </div>
                </div>
                {checkRes.denial_reason && !checkRes.allowed && (
                  <div className="rounded-lg border border-rose-500/25 bg-slate-950 px-3 py-2 text-xs text-rose-200">
                    <strong>Reason:</strong> {checkRes.denial_reason}
                  </div>
                )}
                <div>
                  <h3 className="mb-2 text-xs font-semibold text-white">Recursive Evaluation Proof Tree</h3>
                  <div className="max-h-[380px] overflow-auto rounded-xl border border-slate-800 bg-[#060a12] p-3">
                    {checkRes.proof && <ProofTree node={checkRes.proof} depth={0} />}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* 2. Tuples & Zookies */}
      {tab === 'tuples' && (
        <div className="space-y-4">
          <div className="grid gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 md:grid-cols-12">
            <div className="md:col-span-2"><Field label="Tenant" value={tenant} onChange={setTenant} /></div>
            <div className="md:col-span-3"><Field label="Object" value={newObj} onChange={setNewObj} /></div>
            <div className="md:col-span-2"><Field label="Relation" value={newRel} onChange={setNewRel} /></div>
            <div className="md:col-span-3"><Field label="Subject" value={newSub} onChange={setNewSub} /></div>
            <div className="flex items-end md:col-span-2">
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api<{ zookie: string }>('/api/tuples', {
                      method: 'POST',
                      body: JSON.stringify({ tenant_id: tenant, object: newObj, relation: newRel, subject: newSub }),
                    });
                    flash('ok', `Tuple written — revision advanced to ${res.zookie}.`);
                    await refresh();
                  } catch (err) {
                    flash('err', err instanceof Error ? err.message : 'Write failed');
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                <Plus className="h-3.5 w-3.5" /> Grant Tuple
              </button>
            </div>
          </div>

          <div className="grid gap-3 rounded-2xl border border-cyan-500/20 bg-slate-900/60 p-4 md:grid-cols-12">
            <div className="md:col-span-12 flex items-center gap-2 text-xs font-semibold text-cyan-200">
              <ArrowRightLeft className="h-3.5 w-3.5" /> Atomic Ownership Transfer (<span className="font-mono">POST /api/v1/write-tx</span> · <span className="font-mono">expected_zookie</span> + <span className="font-mono">must_exist</span>)
            </div>
            <div className="md:col-span-3"><Field label="Object" value={txObj} onChange={setTxObj} /></div>
            <div className="md:col-span-2"><Field label="Current Owner" value={txFromSub} onChange={setTxFromSub} /></div>
            <div className="md:col-span-2"><Field label="New Owner" value={txToSub} onChange={setTxToSub} /></div>
            <div className="md:col-span-2"><Field label="Expected Zookie" value={txExpectedZookie} onChange={setTxExpectedZookie} /></div>
            <div className="flex items-end md:col-span-3">
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api<{ zookie: string; applied: number }>('/api/v1/write-tx', {
                      method: 'POST',
                      body: JSON.stringify({
                        tenant_id: tenant,
                        expected_zookie: txExpectedZookie.trim() || undefined,
                        preconditions: [{ operation: 'must_exist', object: txObj, relation: 'owner', subject: txFromSub }],
                        mutations: [
                          { operation: 'delete', object: txObj, relation: 'owner', subject: txFromSub },
                          { operation: 'touch', object: txObj, relation: 'owner', subject: txToSub },
                        ],
                      }),
                    });
                    setTxExpectedZookie(res.zookie);
                    flash('ok', `Atomic WriteTx committed (${res.applied} ops) at ${res.zookie}.`);
                    await refresh();
                  } catch (err) {
                    flash('err', `WriteTx rejected: ${err instanceof Error ? err.message : 'conflict'}`);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
              >
                <ArrowRightLeft className="h-3.5 w-3.5" /> Transfer Atomically
              </button>
            </div>
          </div>

          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Active Relation Tuples</h2>
            <div className="flex items-center gap-2">
              {['', 'acme', 'globex'].map((tf) => (
                <button
                  key={tf || 'all'}
                  type="button"
                  onClick={() => setTupleFilter(tf)}
                  className={`cursor-pointer rounded-lg px-2.5 py-1 text-xs ${tupleFilter === tf ? 'bg-cyan-500/20 text-cyan-200' : 'bg-slate-900 text-slate-400 hover:text-slate-200'}`}
                >
                  {tf || 'All tenants'}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-[11px] text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Tenant</th>
                  <th className="px-4 py-2.5">Object</th>
                  <th className="px-4 py-2.5">Relation</th>
                  <th className="px-4 py-2.5">Subject</th>
                  <th className="px-4 py-2.5">Created Rev</th>
                  <th className="px-4 py-2.5 text-right">Revoke</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                {tuples.map((t) => (
                  <tr key={t.id}>
                    <td className="px-4 py-2 text-slate-300">{t.tenant_id}</td>
                    <td className="px-4 py-2 text-white">{t.object}</td>
                    <td className="px-4 py-2">
                      <span className={`rounded px-2 py-0.5 text-[10px] ${
                        t.relation === 'banned' || t.relation === 'embargo'
                          ? 'bg-rose-500/15 text-rose-300'
                          : 'bg-cyan-500/10 text-cyan-300'
                      }`}>{t.relation}</span>
                      {t.caveat_name && (
                        <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[9.5px] text-amber-300">
                          {t.caveat_name}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-emerald-200">{t.subject}</td>
                    <td className="px-4 py-2 text-slate-400">zk-{t.created_rev}</td>
                    <td className="px-4 py-2 text-right">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const res = await api<{ zookie: string }>('/api/tuples', {
                              method: 'DELETE',
                              body: JSON.stringify({ tenant_id: t.tenant_id, object: t.object, relation: t.relation, subject: t.subject }),
                            });
                            flash('ok', `Revoked ${t.object}#${t.relation}@${t.subject} → ${res.zookie}`);
                            await refresh();
                          } catch (err) {
                            flash('err', err instanceof Error ? err.message : 'Revoke failed');
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 font-sans text-[10px] text-rose-300 hover:bg-rose-500/20"
                      >
                        <Trash2 className="h-3 w-3" /> Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 3. Shadow Policy Diff */}
      {tab === 'diff' && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-3 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 lg:col-span-6">
            <div>
              <h2 className="text-sm font-semibold text-white">Candidate Policy Schema (JSON)</h2>
              <p className="text-xs text-slate-400">Simulate exact blast radius across every tenant edge before publishing.</p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button type="button" onClick={() => applyDiffPreset('unban')} className="cursor-pointer rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-500/20">
                Remove #banned Exclusion
              </button>
              <button type="button" onClick={() => applyDiffPreset('no-arrow')} className="cursor-pointer rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20">
                Disable Folder Inheritance
              </button>
              <button type="button" onClick={() => applyDiffPreset('unembargo')} className="cursor-pointer rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20">
                Remove Dataset Embargo
              </button>
            </div>
            <textarea
              value={candidateJSON}
              onChange={(e) => setCandidateJSON(e.target.value)}
              rows={16}
              className="w-full rounded-xl border border-slate-800 bg-[#060a12] p-3 font-mono text-[10.5px] text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex gap-2">
              <button type="button" disabled={busy} onClick={() => void runDiff()} className="flex-1 cursor-pointer rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400">
                Simulate Blast Radius
              </button>
              <button type="button" disabled={busy} onClick={() => void publishSchema()} className="cursor-pointer rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25">
                Publish Schema
              </button>
            </div>
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 lg:col-span-6">
            <h2 className="text-sm font-semibold text-white">Shadow Rollout Blast-Radius Report</h2>
            {!diffReport ? (
              <div className="rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-10 text-center text-xs text-slate-400">
                Pick a policy mutation preset (or edit the schema JSON) and click <strong className="text-cyan-300">Simulate Blast Radius</strong>.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                  <Kpi label="Evaluated" value={String(diffReport.total_evaluated)} sub={`tenant: ${diffReport.tenant_id}`} />
                  <Kpi label="Granted (+)" value={String(diffReport.granted_count)} sub="newly allowed" accent="text-emerald-300" />
                  <Kpi label="Revoked (−)" value={String(diffReport.revoked_count)} sub="newly denied" accent="text-rose-300" />
                  <Kpi label="Blast Radius" value={`${diffReport.blast_radius_pct.toFixed(1)}%`} sub="edges flipped" accent="text-amber-300" />
                </div>
                <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#060a12]">
                  {diffReport.changes.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-400">No permissions changed under candidate schema.</div>
                  ) : (
                    <table className="w-full text-left text-[11px]">
                      <thead className="border-b border-slate-800 text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Permission</th>
                          <th className="px-3 py-2">Subject</th>
                          <th className="px-3 py-2">Change</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70 font-mono">
                        {diffReport.changes.map((c, idx) => (
                          <tr key={idx}>
                            <td className="px-3 py-2 text-white">{c.object}#{c.relation}</td>
                            <td className="px-3 py-2 text-slate-300">{c.subject}</td>
                            <td className="px-3 py-2">
                              <span className={`rounded px-2 py-0.5 text-[10px] ${
                                c.delta === 'granted' ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
                              }`}>
                                {c.before ? 'ALLOW' : 'DENY'} → {c.after ? 'ALLOW' : 'DENY'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </>
            )}

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 space-y-2">
              <div className="text-xs font-semibold text-white">Immutable Schema Version History</div>
              <div className="divide-y divide-slate-800/80 text-[11px]">
                {schemas.map((sc) => (
                  <div key={sc.version} className="flex items-center justify-between gap-2 py-2">
                    <div>
                      <span className="font-mono text-cyan-300">v{sc.version}</span>{' '}
                      <span className="text-slate-200">{sc.name}</span>
                      {sc.active && (
                        <span className="ml-2 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[9.5px] text-emerald-300">
                          ACTIVE
                        </span>
                      )}
                      <div className="font-mono text-[9.5px] text-slate-500">by {sc.created_by} · {sc.created_at.slice(0, 19)}Z</div>
                    </div>
                    {!sc.active && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const res = await api<{ zookie: string; schema: { version: number } }>(`/api/schemas/${sc.version}/rollback`, {
                              method: 'POST',
                            });
                            flash('ok', `Rolled back active schema to v${res.schema.version} at ${res.zookie}.`);
                            setDiffReport(null);
                            await refresh();
                          } catch (err) {
                            flash('err', err instanceof Error ? err.message : 'Rollback failed');
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="inline-flex cursor-pointer items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[10.5px] font-medium text-amber-200 hover:bg-amber-500/25"
                      >
                        <RotateCcw className="h-3 w-3" /> Rollback
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 4. List & Expand */}
      {tab === 'explorer' && (
        <div className="grid gap-5 lg:grid-cols-3">
          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">Reverse Lookup (<span className="font-mono">ListObjects</span>)</h2>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <Field label="Subject" value={listSub} onChange={setListSub} />
              <Field label="Relation" value={listRel} onChange={setListRel} />
              <Field label="Namespace" value={listNS} onChange={setListNS} />
              <Field label="Page Limit" value={String(listObjLimit)} onChange={(v) => setListObjLimit(Math.max(1, Number(v) || 50))} />
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={async () => {
                  try {
                    const res = await api<{ objects: string[]; total: number; next_cursor: string }>('/api/v1/list-objects', {
                      method: 'POST',
                      body: JSON.stringify({ tenant_id: tenant, subject: listSub, relation: listRel, namespace: listNS, limit: listObjLimit }),
                    });
                    setListedObjects(res.objects ?? []);
                    setListObjTotal(res.total ?? res.objects.length);
                    setListObjCursor(res.next_cursor ?? '');
                  } catch (err) {
                    flash('err', err instanceof Error ? err.message : 'ListObjects failed');
                  }
                }}
                className="flex-1 cursor-pointer rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                List Objects
              </button>
              {listObjCursor && (
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const res = await api<{ objects: string[]; next_cursor: string }>('/api/v1/list-objects', {
                        method: 'POST',
                        body: JSON.stringify({ tenant_id: tenant, subject: listSub, relation: listRel, namespace: listNS, limit: listObjLimit, cursor: listObjCursor }),
                      });
                      setListedObjects((prev) => [...(prev ?? []), ...(res.objects ?? [])]);
                      setListObjCursor(res.next_cursor ?? '');
                    } catch (err) {
                      flash('err', err instanceof Error ? err.message : 'Next page failed');
                    }
                  }}
                  className="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs text-slate-200 hover:bg-slate-700"
                >
                  Next Page
                </button>
              )}
            </div>
            {listedObjects && (
              <div className="rounded-xl border border-slate-800 bg-[#060a12] p-3 font-mono text-xs">
                <div className="mb-1.5 text-[10px] text-slate-500">
                  showing {listedObjects.length} of {listObjTotal} {listObjCursor ? `(next_cursor=${listObjCursor})` : ''}
                </div>
                {listedObjects.length === 0 ? (
                  <span className="text-slate-400">No accessible objects.</span>
                ) : (
                  <ul className="space-y-1">
                    {listedObjects.map((o) => <li key={o} className="text-emerald-300">✓ {o}</li>)}
                  </ul>
                )}
              </div>
            )}
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5">
            <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-white">
              <Users className="h-4 w-4 text-amber-300" /> Who Has Access (<span className="font-mono">ListSubjects</span>)
            </h2>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <Field label="Object" value={subObj} onChange={setSubObj} />
              <Field label="Relation" value={subRel} onChange={setSubRel} />
              <Field label="Subject Type" value={subType} onChange={setSubType} />
              <div className="flex items-end">
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const res = await api<{ subjects: SubjectMatch[]; next_cursor: string }>('/api/v1/list-subjects', {
                        method: 'POST',
                        body: JSON.stringify({ tenant_id: tenant, object: subObj, relation: subRel, subject_type: subType, limit: 20 }),
                      });
                      setListedSubjects(res.subjects ?? []);
                      setSubCursor(res.next_cursor ?? '');
                    } catch (err) {
                      flash('err', err instanceof Error ? err.message : 'ListSubjects failed');
                    }
                  }}
                  className="w-full cursor-pointer rounded-lg bg-amber-400 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-300"
                >
                  List Subjects
                </button>
              </div>
            </div>
            {listedSubjects && (
              <div className="rounded-xl border border-slate-800 bg-[#060a12] p-3 font-mono text-xs">
                {listedSubjects.length === 0 ? (
                  <span className="text-slate-400">No subjects matched.</span>
                ) : (
                  <ul className="space-y-1.5">
                    {listedSubjects.map((m) => (
                      <li key={m.subject} className="flex flex-wrap items-center justify-between gap-2">
                        <span className={m.conditional ? 'text-amber-200' : 'text-emerald-300'}>
                          {m.conditional ? '?' : '✓'} {m.subject}
                        </span>
                        {m.conditional && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[9.5px] text-amber-300">
                            conditional: {m.caveat_name || 'caveat'}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
                {subCursor && <div className="mt-2 text-[10px] text-slate-500">next_cursor={subCursor}</div>}
              </div>
            )}
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5">
            <h2 className="text-sm font-semibold text-white">Userset Expansion (<span className="font-mono">Expand</span>)</h2>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <Field label="Object" value={expandObj} onChange={setExpandObj} />
              <Field label="Relation" value={expandRel} onChange={setExpandRel} />
            </div>
            <button
              type="button"
              onClick={async () => {
                try {
                  const res = await api<{ tree: ExpandNode }>('/api/v1/expand', {
                    method: 'POST',
                    body: JSON.stringify({ tenant_id: tenant, object: expandObj, relation: expandRel }),
                  });
                  setExpandTree(res.tree);
                } catch (err) {
                  flash('err', err instanceof Error ? err.message : 'Expand failed');
                }
              }}
              className="w-full cursor-pointer rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Expand Userset Tree
            </button>
            {expandTree && (
              <div className="max-h-[320px] overflow-auto rounded-xl border border-slate-800 bg-[#060a12] p-3">
                <ExpandTreeView node={expandTree} depth={0} />
              </div>
            )}
          </div>
        </div>
      )}

      {/* 1b. Interactive Relation Graph */}
      {tab === 'graph' && (
        <div className="rounded-2xl border border-slate-800/80 bg-slate-900/60 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">Tenant Ontology Relation Graph ({tenant})</h2>
              <p className="text-xs text-slate-400">Live SVG graph of direct grants, parent/org arrows, fail-closed ABAC caveats, and explicit exclusions.</p>
            </div>
            <div className="flex gap-1.5">
              {['acme', 'globex'].map((tid) => (
                <button
                  key={tid}
                  type="button"
                  onClick={() => setTenant(tid)}
                  className={`cursor-pointer rounded-lg px-2.5 py-1 text-xs ${tenant === tid ? 'bg-cyan-500/20 text-cyan-200' : 'bg-slate-950 text-slate-400 hover:text-slate-200'}`}
                >
                  {tid}
                </button>
              ))}
            </div>
          </div>
          <RelationGraph tuples={tuples} tenant={tenant} />
        </div>
      )}

      {/* 3b. Least-Privilege Advisor & Live New-Enemy Consistency Lab */}
      {tab === 'advisor' && (
        <div className="space-y-5">
          <div className="grid gap-4 md:grid-cols-12">
            <div className="rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 md:col-span-5 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-white">Live New-Enemy Consistency Probe</h2>
                  <p className="text-[11px] text-slate-400">Grants → warms cache ALLOW → revokes → verifies immediate DENY + historical ALLOW.</p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await api<ConsistencyProbeResult>('/api/v1/verify-consistency', { method: 'POST', body: '{}' });
                      setProbe(res);
                      flash('ok', `Consistency probe ${res.passed ? 'PASSED' : 'FAILED'} (stale_allows=${res.stale_allows}).`);
                      await refresh();
                    } catch (err) {
                      flash('err', err instanceof Error ? err.message : 'Probe failed');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="cursor-pointer whitespace-nowrap rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Run Probe
                </button>
              </div>
              {probe ? (
                <div className="rounded-xl border border-emerald-500/30 bg-[#060a12] p-3 font-mono text-[11px] space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Result</span>
                    <span className={probe.passed ? 'text-emerald-300 font-bold' : 'text-rose-300 font-bold'}>
                      {probe.passed ? 'PASS (0 stale allows)' : 'FAIL'}
                    </span>
                  </div>
                  <div className="flex justify-between"><span className="text-slate-400">Grant ({probe.grant_zookie})</span><span className="text-emerald-300">ALLOW (cached={String(probe.cache_warm_hit)})</span></div>
                  <div className="flex justify-between"><span className="text-slate-400">Revoke ({probe.revoke_zookie})</span><span className="text-rose-300">{probe.post_revoke_allow ? 'ALLOW (STALE!)' : `DENY (${probe.post_latency_us} µs)`}</span></div>
                  <div className="flex justify-between"><span className="text-slate-400">At-Zookie ({probe.grant_zookie})</span><span className="text-cyan-300">{probe.historical_allow ? 'ALLOW (MVCC intact)' : 'DENY'}</span></div>
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-4 text-center text-xs text-slate-400">
                  Click <strong className="text-cyan-300">Run Probe</strong> to verify zero stale decisions live.
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4 md:col-span-7 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-sm font-semibold text-white">Least-Privilege &amp; Graph Hygiene Score ({tenant})</h2>
                <p className="text-xs text-slate-400">Deterministic graph analyzer detecting cycles, shadowed exclusions, uncaveated datasets, and expiring TTL grants.</p>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className={`font-mono text-3xl font-bold ${(advisor?.risk_score ?? 0) >= 60 ? 'text-rose-300' : (advisor?.risk_score ?? 0) >= 30 ? 'text-amber-300' : 'text-emerald-300'}`}>
                    {advisor?.risk_score ?? 0}<span className="text-sm text-slate-500">/100</span>
                  </div>
                  <div className="text-[10px] text-slate-400">{advisor?.findings.length ?? 0} findings · {advisor?.tuple_count ?? 0} edges</div>
                </div>
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-[11px] text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Finding</th>
                  <th className="px-4 py-2.5">Target Edge</th>
                  <th className="px-4 py-2.5">Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {(advisor?.findings ?? []).map((f) => (
                  <tr key={f.id}>
                    <td className="px-4 py-2.5">
                      <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] uppercase ${
                        f.severity === 'high'
                          ? 'bg-rose-500/15 text-rose-300'
                          : f.severity === 'medium'
                            ? 'bg-amber-500/15 text-amber-300'
                            : 'bg-sky-500/15 text-sky-300'
                      }`}>{f.severity}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-white">{f.title}</div>
                      <div className="text-[11px] text-slate-400">{f.detail}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10.5px] text-cyan-300">{f.target}</td>
                    <td className="max-w-xs px-4 py-2.5 text-[11px] text-slate-300">{f.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 4b. Policy Regression Suite (12 Assertions) */}
      {tab === 'evals' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/80 bg-slate-900/60 p-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Policy Regression Suite (12 Adversarial Assertions)</h2>
              <p className="text-xs text-slate-400">
                Verifies inheritance, exclusions, fail-closed ABAC caveats, cross-tenant isolation, and cycle guards against live schema v{evals?.schema_version ?? 1}.
              </p>
            </div>
            <div className="flex items-center gap-4">
              <div className="text-right font-mono">
                <div className={`text-2xl font-bold ${(evals?.failed_cases ?? 0) === 0 ? 'text-emerald-300' : 'text-rose-300'}`}>
                  {evals ? `${evals.passed_cases}/${evals.total_cases}` : '—'}
                </div>
                <div className="text-[10px] text-slate-400">{evals ? `${evals.pass_rate_pct.toFixed(0)}% pass · ${evals.zookie}` : 'loading'}</div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const rep = await api<PolicyEvalReport>('/api/v1/evals');
                    setEvals(rep);
                    flash(rep.failed_cases === 0 ? 'ok' : 'err', `Regression suite: ${rep.passed_cases}/${rep.total_cases} passed.`);
                  } catch (err) {
                    flash('err', err instanceof Error ? err.message : 'Eval failed');
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Re-Run Suite
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-[11px] text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">ID</th>
                  <th className="px-3.5 py-2.5">Assertion</th>
                  <th className="px-3.5 py-2.5">Edge &amp; Context</th>
                  <th className="px-3.5 py-2.5">Expected</th>
                  <th className="px-3.5 py-2.5">Actual</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5">Proof Note</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-[11px]">
                {(evals?.cases ?? []).map((c) => (
                  <tr key={c.id}>
                    <td className="px-3.5 py-2 font-mono text-cyan-300">{c.id}</td>
                    <td className="px-3.5 py-2 font-medium text-white">{c.name}</td>
                    <td className="px-3.5 py-2 font-mono text-[10px] text-slate-300">
                      [{c.tenant_id}] {c.object}#{c.relation}@{c.subject}
                      {c.context && (
                        <div className="mt-0.5 text-[9.5px] text-amber-300">{JSON.stringify(c.context)}</div>
                      )}
                    </td>
                    <td className="px-3.5 py-2 font-mono">{c.expected ? 'ALLOW' : 'DENY'}</td>
                    <td className="px-3.5 py-2 font-mono">{c.actual ? 'ALLOW' : 'DENY'}</td>
                    <td className="px-3.5 py-2">
                      <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        c.passed ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
                      }`}>{c.passed ? 'PASS' : 'FAIL'}</span>
                      {c.cycle_detected && (
                        <span className="ml-1 rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[9.5px] text-sky-300">cycle</span>
                      )}
                    </td>
                    <td className="max-w-xs px-3.5 py-2 text-[10.5px] text-slate-400">{c.reason || 'matched rewrite path'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 4c. Transactional SIEM Outbox */}
      {tab === 'outbox' && (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-5">
            <Kpi label="Pending" value={String(outbox?.counts.pending ?? 0)} sub="awaiting SIEM ack" accent="text-amber-300" />
            <Kpi label="Delivered" value={String(outbox?.counts.delivered ?? 0)} sub="idempotent ack" accent="text-emerald-300" />
            <Kpi label="Dead Letter" value={String(outbox?.counts.dead_letter ?? 0)} sub=">=3 failed attempts" accent="text-rose-300" />
            <Kpi label="Delivery Mode" value={outbox?.webhook_configured ? 'HTTPS Webhook' : 'Simulated SIEM'} sub="X-Signature-SHA256" accent="text-cyan-300" />
            <div className="flex items-center rounded-xl border border-slate-800/80 bg-slate-900/60 p-3.5">
              <button
                type="button"
                disabled={busy || (outbox?.counts.pending ?? 0) === 0}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api<{ delivered: number; failed: number }>('/api/outbox/deliver-pending', { method: 'POST' });
                    flash('ok', `Dispatched pending outbox: ${res.delivered} delivered, ${res.failed} failed.`);
                    await refresh();
                  } catch (err) {
                    flash('err', err instanceof Error ? err.message : 'Batch delivery failed');
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
              >
                <Send className="h-3.5 w-3.5" /> Deliver Pending
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-[11px] text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">ID / Zookie</th>
                  <th className="px-3.5 py-2.5">Event</th>
                  <th className="px-3.5 py-2.5">Idempotency Key</th>
                  <th className="px-3.5 py-2.5">HMAC / SHA-256 Digest</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono text-[10.5px]">
                {(outbox?.items ?? []).map((ev) => (
                  <tr key={ev.id}>
                    <td className="px-3.5 py-2 text-cyan-300">#{ev.id} · zk-{ev.revision}</td>
                    <td className="px-3.5 py-2 text-white">{ev.event_type}</td>
                    <td className="px-3.5 py-2 text-slate-300">{ev.idempotency_key}</td>
                    <td className="px-3.5 py-2 text-slate-400" title={ev.signature_sha256}>
                      {ev.signature_sha256.slice(0, 26)}…
                    </td>
                    <td className="px-3.5 py-2">
                      <span className={`rounded-full px-2 py-0.5 text-[10px] ${
                        ev.status === 'delivered'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : ev.status === 'dead_letter'
                            ? 'bg-rose-500/15 text-rose-300'
                            : 'bg-amber-500/15 text-amber-300'
                      }`}>
                        {ev.status} ({ev.attempts}/3)
                      </span>
                      {ev.last_error && <div className="mt-0.5 font-sans text-[10px] text-rose-300">{ev.last_error}</div>}
                    </td>
                    <td className="px-3.5 py-2 text-right font-sans">
                      {ev.status === 'delivered' ? (
                        <span className="text-[10.5px] text-emerald-400">Ack&apos;d</span>
                      ) : (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const ep = ev.status === 'dead_letter' ? 'retry' : 'deliver';
                              await api(`/api/outbox/${ev.id}/${ep}`, { method: 'POST' });
                              flash('ok', `Outbox #${ev.id} (${ev.event_type}) delivered.`);
                              await refresh();
                            } catch (err) {
                              flash('err', err instanceof Error ? err.message : 'Delivery failed');
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="cursor-pointer rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[10.5px] text-cyan-200 hover:bg-slate-700"
                        >
                          {ev.status === 'dead_letter' ? 'Retry' : 'Deliver'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 5. Audit & Metrics */}
      {tab === 'audit' && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-3 lg:col-span-7">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Immutable Tuple &amp; Policy Ledger</h2>
              <a
                href="/api/export/audit.csv"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <Download className="h-3.5 w-3.5" /> Export CSV
              </a>
            </div>
            <div className="overflow-x-auto rounded-2xl border border-slate-800/80 bg-slate-900/60">
              <table className="w-full text-left text-[11px]">
                <thead className="bg-slate-950 text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Rev</th>
                    <th className="px-3 py-2">Event</th>
                    <th className="px-3 py-2">Tenant</th>
                    <th className="px-3 py-2">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td className="px-3 py-2 text-cyan-300">zk-{a.revision}</td>
                      <td className="px-3 py-2 text-slate-300">{a.event_type}</td>
                      <td className="px-3 py-2 text-slate-400">{a.tenant_id}</td>
                      <td className="px-3 py-2 font-sans text-slate-200">{a.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <div className="space-y-3 lg:col-span-5">
            <h2 className="inline-flex items-center gap-2 text-sm font-semibold text-white">
              <Activity className="h-4 w-4 text-emerald-300" /> Prometheus Exposition (<span className="font-mono">/metrics</span>)
            </h2>
            <pre className="max-h-[420px] overflow-auto rounded-2xl border border-slate-800 bg-[#060a12] p-3 font-mono text-[10px] text-emerald-200">
              {promText || 'Loading…'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

function Kpi({ label, value, sub, accent = 'text-white' }: { label: string; value: string; sub?: string; accent?: string }) {
  return (
    <div className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-3.5">
      <div className="text-[11px] text-slate-400">{label}</div>
      <div className={`mt-1 font-mono text-lg font-bold ${accent}`}>{value}</div>
      {sub && <div className="mt-0.5 text-[10px] text-slate-500">{sub}</div>}
    </div>
  );
}

function Field({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) {
  return (
    <label className="block space-y-1">
      <span className="text-[11px] text-slate-400">{label}</span>
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
      />
    </label>
  );
}

function ProofTree({ node, depth }: { node: ProofNode; depth: number }) {
  return (
    <div style={{ marginLeft: depth > 0 ? 10 : 0 }} className="border-l border-slate-800 pl-2 py-0.5 text-[10.5px]">
      <div className="flex flex-wrap items-center gap-2 font-mono">
        <span className={`rounded px-1.5 py-0.5 text-[9.5px] font-semibold ${
          node.matched ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
        }`}>
          {node.matched ? 'MATCH' : 'MISS'}
        </span>
        <span className="text-cyan-300">{node.rule}</span>
        <span className="text-slate-300">{node.target}</span>
      </div>
      {node.note && <div className="mt-0.5 pl-1 text-[10px] text-slate-400">{node.note}</div>}
      {node.children?.map((ch, idx) => <ProofTree key={idx} node={ch} depth={depth + 1} />)}
    </div>
  );
}

function ExpandTreeView({ node, depth }: { node: ExpandNode; depth: number }) {
  return (
    <div style={{ marginLeft: depth > 0 ? 10 : 0 }} className="border-l border-slate-800 pl-2 py-0.5 font-mono text-[10.5px]">
      <span className="mr-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[9px] text-cyan-300">{node.kind}</span>
      <span className="break-all text-slate-200">{node.label}</span>
      {node.children?.map((ch, idx) => <ExpandTreeView key={idx} node={ch} depth={depth + 1} />)}
    </div>
  );
}
