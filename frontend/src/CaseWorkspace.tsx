import React, { useState, useEffect } from 'react';
import {
  FolderPlus,
  Shield,
  FileText,
  Scale,
  CheckCircle2,
  AlertCircle,
  Database,
  Lock,
  Trash2,
  Plus,
  RefreshCw
} from 'lucide-react';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

interface CaseSummary {
  case_id: string;
  title: string;
  subject: string;
  created_at: string;
  requirements_count: number;
  evidence_count: number;
  judgments_count: number;
}

interface Requirement {
  pr_id: string;
  question: string;
  category: string;
  status: string;
}

interface EvidenceItem {
  uid: string;
  source_type: string;
  source_url?: string;
  collection_method: string;
  collected_at: string;
  sha256: string;
  rating_reliability: string;
  rating_credibility: string;
  pr_id: string;
  outcome: string;
  notes?: string;
}

interface JudgmentItem {
  kj_id: string;
  pr_id: string;
  hypothesis: string;
  evidence_uids: string[];
  likelihood: string;
  confidence: string;
  reasoning: string;
  what_would_change_it: string;
  reviewer_verdict: string;
}

interface CaseDetail {
  case_id: string;
  title: string;
  subject: string;
  created_at: string;
  retention_days: number;
  opsec_policy: string;
  requirements: Requirement[];
  evidence: EvidenceItem[];
  judgments: JudgmentItem[];
}

export function CaseWorkspace() {
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [activeCase, setActiveCase] = useState<CaseDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<'evidence' | 'ach' | 'compliance'>('evidence');

  // New Case Modal State
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newSubject, setNewSubject] = useState('');
  const [newTitle, setNewTitle] = useState('');
  const [newPrs, setNewPrs] = useState<string[]>(['Identity attribution and alias link']);
  const [newRetention, setNewRetention] = useState(730);
  const [newOpsec, setNewOpsec] = useState('PALE_SHIELD');

  // New Evidence Modal State
  const [showCollectModal, setShowCollectModal] = useState(false);
  const [collectPr, setCollectPr] = useState('');
  const [collectContent, setCollectContent] = useState('');
  const [collectSource, setCollectSource] = useState('manual:operator');
  const [collectOutcome, setCollectOutcome] = useState('found');

  // Compliance State
  const [dsarReport, setDsarReport] = useState<any | null>(null);
  const [art22Audit, setArt22Audit] = useState<any | null>(null);

  const fetchCases = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/cases`);
      if (res.ok) {
        const data = await res.json();
        setCases(data);
        if (data.length > 0 && !selectedCaseId) {
          setSelectedCaseId(data[0].case_id);
        }
      }
    } catch (err) {
      console.error('Failed to load cases', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchCaseDetail = async (cid: string) => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/cases/${cid}`);
      if (res.ok) {
        const data = await res.json();
        setActiveCase(data);
        if (data.requirements && data.requirements.length > 0) {
          setCollectPr(data.requirements[0].pr_id);
        }
      }
    } catch (err) {
      console.error('Failed to load case detail', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCases();
  }, []);

  useEffect(() => {
    if (selectedCaseId) {
      fetchCaseDetail(selectedCaseId);
      setDsarReport(null);
      setArt22Audit(null);
    }
  }, [selectedCaseId]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSubject.trim()) return;
    try {
      const res = await fetch(`${API_BASE}/api/cases`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          subject: newSubject.trim(),
          title: newTitle.trim() || undefined,
          requirements: newPrs.filter(q => q.trim().length > 0),
          retention_days: newRetention,
          opsec_policy: newOpsec,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setShowCreateModal(false);
        setNewSubject('');
        setNewTitle('');
        await fetchCases();
        setSelectedCaseId(data.case_id);
      }
    } catch (err) {
      console.error('Failed to create case', err);
    }
  };

  const handleCollectEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCaseId || !collectContent.trim()) return;
    try {
      const res = await fetch(`${API_BASE}/api/cases/${selectedCaseId}/evidence`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          focus: collectPr,
          content: collectContent,
          source_type: collectSource,
          outcome: collectOutcome,
        }),
      });
      if (res.ok) {
        setShowCollectModal(false);
        setCollectContent('');
        await fetchCaseDetail(selectedCaseId);
      }
    } catch (err) {
      console.error('Failed to capture evidence', err);
    }
  };

  const handleLoadCompliance = async () => {
    if (!selectedCaseId) return;
    try {
      const [dsarRes, art22Res] = await Promise.all([
        fetch(`${API_BASE}/api/cases/${selectedCaseId}/compliance/dsar`),
        fetch(`${API_BASE}/api/cases/${selectedCaseId}/compliance/art22`),
      ]);
      if (dsarRes.ok) setDsarReport(await dsarRes.json());
      if (art22Res.ok) setArt22Audit(await art22Res.json());
    } catch (err) {
      console.error('Failed to load compliance', err);
    }
  };

  const handlePurgeCase = async () => {
    if (!selectedCaseId || !confirm(`Crypto-shred case ${selectedCaseId}? This action deletes the encryption key irreversibly.`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/cases/${selectedCaseId}?shred=true`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setSelectedCaseId(null);
        setActiveCase(null);
        await fetchCases();
      }
    } catch (err) {
      console.error('Failed to purge case', err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Workspace Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900 border border-slate-800 p-6 rounded-2xl">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-indigo-500/10 border border-indigo-500/20 text-indigo-400 rounded-xl">
            <Lock className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              Intelligence Case Workspace
              <span className="text-xs px-2.5 py-0.5 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 font-mono">
                ICD 203 / AES-256-GCM
              </span>
            </h2>
            <p className="text-sm text-slate-400">Offline evidence vault, ACH adjudication matrix, and compliance audit trail</p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => setShowCreateModal(true)}
            className="flex items-center gap-2 px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-sm font-medium transition"
          >
            <FolderPlus className="w-4 h-4" /> New Encrypted Case
          </button>
          <button
            onClick={fetchCases}
            disabled={loading}
            className="p-2 border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl transition"
            title="Refresh Cases"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Case Selector Strip */}
      {cases.length > 0 && (
        <div className="flex items-center gap-3 overflow-x-auto pb-2">
          {cases.map((c) => (
            <button
              key={c.case_id}
              onClick={() => setSelectedCaseId(c.case_id)}
              className={`flex-shrink-0 text-left p-3.5 rounded-xl border transition ${
                selectedCaseId === c.case_id
                  ? 'bg-indigo-950/40 border-indigo-500/50 text-white shadow-lg shadow-indigo-950/20'
                  : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
              }`}
            >
              <div className="text-xs font-mono font-bold text-indigo-400">{c.case_id}</div>
              <div className="text-sm font-semibold truncate max-w-[200px]">{c.title || c.subject}</div>
              <div className="text-xs text-slate-500 mt-1 flex items-center gap-2">
                <span>{c.evidence_count} items</span>
                <span>•</span>
                <span>{c.judgments_count} judgments</span>
              </div>
            </button>
          ))}
        </div>
      )}

      {/* Active Case Workspace */}
      {activeCase ? (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
          {/* Active Case Sub-header */}
          <div className="p-6 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/80">
            <div>
              <div className="flex items-center gap-2 mb-1">
                <span className="text-xs font-mono text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded border border-indigo-500/20">
                  {activeCase.case_id}
                </span>
                <span className="text-xs text-slate-400 bg-slate-800 px-2 py-0.5 rounded border border-slate-700">
                  OPSEC: {activeCase.opsec_policy}
                </span>
                <span className="text-xs text-slate-400 bg-slate-800 px-2 py-0.5 rounded border border-slate-700">
                  Retention: {activeCase.retention_days}d
                </span>
              </div>
              <h3 className="text-lg font-bold text-white">{activeCase.title}</h3>
              <p className="text-xs text-slate-400">Subject: <span className="text-slate-200 font-medium">{activeCase.subject}</span></p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setShowCollectModal(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-indigo-300 border border-indigo-500/30 rounded-lg text-xs font-medium transition"
              >
                <Plus className="w-3.5 h-3.5" /> Capture Evidence
              </button>
              <button
                onClick={handlePurgeCase}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-red-950/30 hover:bg-red-900/40 text-red-400 border border-red-800/40 rounded-lg text-xs font-medium transition"
              >
                <Trash2 className="w-3.5 h-3.5" /> Purge / Shred
              </button>
            </div>
          </div>

          {/* Tab Navigation */}
          <div className="flex border-b border-slate-800 px-6 gap-6 text-sm">
            <button
              onClick={() => setActiveTab('evidence')}
              className={`py-3.5 border-b-2 font-medium transition flex items-center gap-2 ${
                activeTab === 'evidence'
                  ? 'border-indigo-500 text-indigo-400'
                  : 'border-transparent text-slate-400 hover:text-slate-300'
              }`}
            >
              <Database className="w-4 h-4" /> Evidence Vault ({activeCase.evidence?.length || 0})
            </button>
            <button
              onClick={() => setActiveTab('ach')}
              className={`py-3.5 border-b-2 font-medium transition flex items-center gap-2 ${
                activeTab === 'ach'
                  ? 'border-indigo-500 text-indigo-400'
                  : 'border-transparent text-slate-400 hover:text-slate-300'
              }`}
            >
              <Scale className="w-4 h-4" /> ACH Adjudication ({activeCase.judgments?.length || 0})
            </button>
            <button
              onClick={() => {
                setActiveTab('compliance');
                handleLoadCompliance();
              }}
              className={`py-3.5 border-b-2 font-medium transition flex items-center gap-2 ${
                activeTab === 'compliance'
                  ? 'border-indigo-500 text-indigo-400'
                  : 'border-transparent text-slate-400 hover:text-slate-300'
              }`}
            >
              <Shield className="w-4 h-4" /> Compliance & Art 22
            </button>
          </div>

          {/* Tab Content */}
          <div className="p-6">
            {activeTab === 'evidence' && (
              <div className="space-y-6">
                {/* PR Checklist */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-4">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-2">
                    <FileText className="w-3.5 h-3.5 text-indigo-400" /> Priority Requirements
                  </h4>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {activeCase.requirements?.map((req) => (
                      <div key={req.pr_id} className="p-3 bg-slate-900 border border-slate-800 rounded-lg flex items-start gap-3">
                        <span className="text-xs font-mono font-bold text-indigo-400 bg-indigo-500/10 px-1.5 py-0.5 rounded">
                          {req.pr_id}
                        </span>
                        <div className="flex-1 min-w-0">
                          <p className="text-xs text-slate-200 font-medium">{req.question}</p>
                          <span className="text-[10px] text-slate-500 uppercase tracking-wider">{req.category}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Evidence Vault Table */}
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                        <th className="py-3 px-3">UID</th>
                        <th className="py-3 px-3">Admiralty</th>
                        <th className="py-3 px-3">Focus PR</th>
                        <th className="py-3 px-3">Source & Method</th>
                        <th className="py-3 px-3">SHA-256 (AES-256-GCM)</th>
                        <th className="py-3 px-3">Outcome</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {activeCase.evidence?.map((ev) => (
                        <tr key={ev.uid} className="hover:bg-slate-800/30 transition">
                          <td className="py-3 px-3 font-mono text-indigo-400 font-medium">{ev.uid}</td>
                          <td className="py-3 px-3">
                            <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/20 text-amber-300 font-bold font-mono">
                              {ev.rating_reliability}{ev.rating_credibility}
                            </span>
                          </td>
                          <td className="py-3 px-3 font-mono text-slate-300">{ev.pr_id || '—'}</td>
                          <td className="py-3 px-3">
                            <span className="text-slate-300">{ev.source_type}</span>
                            <span className="text-slate-500 ml-1">({ev.collection_method})</span>
                          </td>
                          <td className="py-3 px-3 font-mono text-slate-400 text-[11px]" title={ev.sha256}>
                            {ev.sha256 ? `${ev.sha256.slice(0, 16)}...` : '—'}
                          </td>
                          <td className="py-3 px-3">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-medium uppercase ${
                                ev.outcome === 'found'
                                  ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                                  : 'bg-slate-800 text-slate-400 border border-slate-700'
                              }`}
                            >
                              {ev.outcome}
                            </span>
                          </td>
                        </tr>
                      ))}
                      {(!activeCase.evidence || activeCase.evidence.length === 0) && (
                        <tr>
                          <td colSpan={6} className="py-8 text-center text-slate-500">
                            Vault empty. Click "Capture Evidence" to capture records into AES-256-GCM encrypted vault.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {activeTab === 'ach' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                    <Scale className="w-3.5 h-3.5 text-indigo-400" /> Analytical Confidence & Likelihood Judgments
                  </h4>
                </div>

                <div className="grid grid-cols-1 gap-4">
                  {activeCase.judgments?.map((j) => (
                    <div key={j.kj_id} className="p-4 bg-slate-950/70 border border-slate-800 rounded-xl space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded border border-indigo-500/20">
                            {j.kj_id}
                          </span>
                          <span className="text-xs font-mono text-slate-400">{j.pr_id}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs px-2.5 py-0.5 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-300 font-semibold">
                            {j.likelihood}
                          </span>
                          <span className="text-xs px-2.5 py-0.5 rounded-full bg-purple-500/10 border border-purple-500/20 text-purple-300 font-semibold">
                            {j.confidence}
                          </span>
                          <span
                            className={`text-xs px-2.5 py-0.5 rounded-full border font-semibold ${
                              j.reviewer_verdict === 'pass'
                                ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                                : 'bg-amber-500/10 border-amber-500/20 text-amber-400'
                            }`}
                          >
                            Review: {j.reviewer_verdict}
                          </span>
                        </div>
                      </div>

                      <div>
                        <div className="text-xs text-slate-400 font-medium">Hypothesis:</div>
                        <p className="text-sm text-slate-200 font-medium mt-0.5">{j.hypothesis}</p>
                      </div>

                      {j.reasoning && (
                        <div>
                          <div className="text-xs text-slate-400 font-medium">Analytical Reasoning:</div>
                          <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">{j.reasoning}</p>
                        </div>
                      )}

                      {j.what_would_change_it && (
                        <div>
                          <div className="text-xs text-slate-400 font-medium">What Would Change It:</div>
                          <p className="text-xs text-slate-400 italic mt-0.5">{j.what_would_change_it}</p>
                        </div>
                      )}
                    </div>
                  ))}
                  {(!activeCase.judgments || activeCase.judgments.length === 0) && (
                    <div className="p-8 text-center text-slate-500 bg-slate-950/40 rounded-xl border border-slate-800/60">
                      No ACH judgments recorded yet.
                    </div>
                  )}
                </div>
              </div>
            )}

            {activeTab === 'compliance' && (
              <div className="space-y-6">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {/* Article 22 Safeguards Card */}
                  <div className="p-5 bg-slate-950/60 border border-slate-800 rounded-xl space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wider text-slate-400">GDPR Article 22 Safeguards</span>
                      {art22Audit?.compliant ? (
                        <span className="flex items-center gap-1 text-xs text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded-full font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Compliant
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-xs text-amber-400 bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 rounded-full font-semibold">
                          <AlertCircle className="w-3.5 h-3.5" /> Pending Review
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Mandates that automated intelligence judgments undergo human-in-the-loop adversarial review before publication.
                    </p>
                    <div className="text-xs text-slate-300 space-y-1 font-mono pt-2 border-t border-slate-800">
                      <div>Total Judgments: {art22Audit?.total_judgments ?? '—'}</div>
                      <div>Passed Review: {art22Audit?.passed_judgments ?? '—'}</div>
                      <div>Human Review Enforced: {art22Audit?.human_review_enforced ? 'YES' : 'NO'}</div>
                    </div>
                  </div>

                  {/* Article 17 Erasure Card */}
                  <div className="p-5 bg-slate-950/60 border border-slate-800 rounded-xl space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold uppercase tracking-wider text-slate-400">GDPR Article 17 Crypto-Shred</span>
                      <span className="text-xs text-indigo-400 bg-indigo-500/10 border border-indigo-500/20 px-2 py-0.5 rounded-full font-semibold">
                        Ready
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Guarantees permanent cryptographic erasure: shreds <code className="text-indigo-300 font-mono">vault.key</code> and encrypted payloads, leaving a nonidentifying audit tombstone.
                    </p>
                    <div className="pt-2 border-t border-slate-800">
                      <button
                        onClick={handlePurgeCase}
                        className="w-full py-2 bg-red-950/40 hover:bg-red-900/40 border border-red-800/40 text-red-300 rounded-lg text-xs font-semibold transition"
                      >
                        Execute Article 17 Erasure
                      </button>
                    </div>
                  </div>
                </div>

                {/* Article 15 DSAR Report */}
                {dsarReport && (
                  <div className="p-5 bg-slate-950/60 border border-slate-800 rounded-xl space-y-3">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                      GDPR Article 15 / CCPA Data Subject Access Report (DSAR)
                    </h4>
                    <pre className="p-4 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-slate-300 overflow-x-auto max-h-64">
                      {JSON.stringify(dsarReport, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="p-12 text-center bg-slate-900/40 border border-slate-800 rounded-2xl text-slate-500">
          No case selected. Choose a case above or create a new encrypted case to begin.
        </div>
      )}

      {/* New Case Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 w-full max-w-lg rounded-2xl p-6 shadow-2xl space-y-5">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <FolderPlus className="w-5 h-5 text-indigo-400" /> Create Encrypted Intelligence Case
            </h3>

            <form onSubmit={handleCreateCase} className="space-y-4">
              <div>
                <label className="text-xs font-semibold text-slate-400 block mb-1">Target Subject *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. johndoe_target"
                  value={newSubject}
                  onChange={(e) => setNewSubject(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-400 block mb-1">Case Title</label>
                <input
                  type="text"
                  placeholder="Optional descriptive title"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-400 block mb-1">Priority Requirements (PR)</label>
                {newPrs.map((pr, idx) => (
                  <div key={idx} className="flex gap-2 mb-2">
                    <input
                      type="text"
                      value={pr}
                      onChange={(e) => {
                        const copy = [...newPrs];
                        copy[idx] = e.target.value;
                        setNewPrs(copy);
                      }}
                      className="flex-1 bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-xs text-white focus:outline-none focus:border-indigo-500"
                    />
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => setNewPrs([...newPrs, ''])}
                  className="text-xs text-indigo-400 hover:text-indigo-300 font-medium"
                >
                  + Add Requirement
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs font-semibold text-slate-400 block mb-1">Retention (Days)</label>
                  <input
                    type="number"
                    value={newRetention}
                    onChange={(e) => setNewRetention(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-400 block mb-1">OPSEC Policy</label>
                  <select
                    value={newOpsec}
                    onChange={(e) => setNewOpsec(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  >
                    <option value="PALE_SHIELD">PALE_SHIELD (Passive)</option>
                    <option value="SILENT_WATCH">SILENT_WATCH</option>
                    <option value="DEEP_TRACE">DEEP_TRACE (Active)</option>
                  </select>
                </div>
              </div>

              <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl text-sm font-medium transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-sm font-medium transition"
                >
                  Create Sealed Vault
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Capture Evidence Modal */}
      {showCollectModal && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 w-full max-w-lg rounded-2xl p-6 shadow-2xl space-y-5">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <Plus className="w-5 h-5 text-indigo-400" /> Capture Evidence to Vault
            </h3>

            <form onSubmit={handleCollectEvidence} className="space-y-4">
              <div>
                <label className="text-xs font-semibold text-slate-400 block mb-1">Target PR</label>
                <select
                  value={collectPr}
                  onChange={(e) => setCollectPr(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                >
                  {activeCase?.requirements?.map((req) => (
                    <option key={req.pr_id} value={req.pr_id}>
                      {req.pr_id}: {req.question}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs font-semibold text-slate-400 block mb-1">Source Type</label>
                  <input
                    type="text"
                    value={collectSource}
                    onChange={(e) => setCollectSource(e.target.value)}
                    placeholder="e.g. manual:operator"
                    className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-400 block mb-1">Outcome</label>
                  <select
                    value={collectOutcome}
                    onChange={(e) => setCollectOutcome(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-sm text-white focus:outline-none focus:border-indigo-500"
                  >
                    <option value="found">found</option>
                    <option value="not-found">not-found</option>
                    <option value="collector-failed">collector-failed</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-400 block mb-1">Evidence Payload / Content</label>
                <textarea
                  required
                  rows={4}
                  value={collectContent}
                  onChange={(e) => setCollectContent(e.target.value)}
                  placeholder="Paste raw text, JSON observations, or file bytes representation..."
                  className="w-full bg-slate-950 border border-slate-800 px-3 py-2 rounded-xl text-xs text-white font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowCollectModal(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl text-sm font-medium transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-xl text-sm font-medium transition"
                >
                  Encrypt & Seal in Vault
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
