import React, { useEffect, useState } from 'react';
import { Calculator, Check, Copy, RotateCcw, X } from 'lucide-react';
import {
  DEFAULT_CVSS4_METRICS,
  evaluateCvss4Metrics,
  parseCvss4Vector,
  type Cvss4Evaluation,
  type Cvss4Metrics,
} from '../utils/cvss4.ts';

interface Cvss4ModalProps {
  open: boolean;
  initialVector?: string;
  initialRationale?: string;
  onClose: () => void;
  onApply: (evaluation: Cvss4Evaluation) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  Critical: 'bg-red-950/70 text-red-300 border-red-700/70',
  High: 'bg-orange-950/70 text-orange-300 border-orange-700/70',
  Medium: 'bg-amber-950/70 text-amber-300 border-amber-700/70',
  Low: 'bg-sky-950/70 text-sky-300 border-sky-700/70',
  Informational: 'bg-slate-900 text-slate-300 border-slate-700',
};

const SEVERITY_SCORE_TEXT: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
  Informational: 'text-slate-400',
};

interface MetricGroupDef<K extends keyof Cvss4Metrics> {
  key: K;
  label: string;
  hint: string;
  options: Array<{ value: Cvss4Metrics[K]; label: string }>;
}

const EXPLOITABILITY_METRICS: Array<MetricGroupDef<'AV' | 'AC' | 'AT' | 'PR' | 'UI'>> = [
  {
    key: 'AV',
    label: 'Attack Vector (AV)',
    hint: 'Context in which exploitation is possible',
    options: [
      { value: 'N', label: 'Network (N)' },
      { value: 'A', label: 'Adjacent (A)' },
      { value: 'L', label: 'Local (L)' },
      { value: 'P', label: 'Physical (P)' },
    ],
  },
  {
    key: 'AC',
    label: 'Attack Complexity (AC)',
    hint: 'Deployment/evasion conditions outside attacker control',
    options: [
      { value: 'L', label: 'Low (L)' },
      { value: 'H', label: 'High (H)' },
    ],
  },
  {
    key: 'AT',
    label: 'Attack Requirements (AT)',
    hint: 'Prerequisite deployment/execution preconditions',
    options: [
      { value: 'N', label: 'None (N)' },
      { value: 'P', label: 'Present (P)' },
    ],
  },
  {
    key: 'PR',
    label: 'Privileges Required (PR)',
    hint: 'Authorization level needed prior to exploit',
    options: [
      { value: 'N', label: 'None (N)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'H', label: 'High (H)' },
    ],
  },
  {
    key: 'UI',
    label: 'User Interaction (UI)',
    hint: 'Human action required beyond the attacker',
    options: [
      { value: 'N', label: 'None (N)' },
      { value: 'P', label: 'Passive (P)' },
      { value: 'A', label: 'Active (A)' },
    ],
  },
];

const VULNERABLE_IMPACT_METRICS: Array<MetricGroupDef<'VC' | 'VI' | 'VA'>> = [
  {
    key: 'VC',
    label: 'Confidentiality (VC)',
    hint: 'Direct information disclosure on vulnerable system',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
  {
    key: 'VI',
    label: 'Integrity (VI)',
    hint: 'Direct data/code modification on vulnerable system',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
  {
    key: 'VA',
    label: 'Availability (VA)',
    hint: 'Service disruption on vulnerable system',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
];

const SUBSEQUENT_IMPACT_METRICS: Array<MetricGroupDef<'SC' | 'SI' | 'SA'>> = [
  {
    key: 'SC',
    label: 'Subsequent Confidentiality (SC)',
    hint: 'Downstream disclosure beyond vulnerable component',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
  {
    key: 'SI',
    label: 'Subsequent Integrity (SI)',
    hint: 'Downstream integrity impact (e.g., XSS DOM tamper)',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
  {
    key: 'SA',
    label: 'Subsequent Availability (SA)',
    hint: 'Downstream service degradation or outage',
    options: [
      { value: 'H', label: 'High (H)' },
      { value: 'L', label: 'Low (L)' },
      { value: 'N', label: 'None (N)' },
    ],
  },
];

const THREAT_ENV_METRICS: Array<MetricGroupDef<'E' | 'CR' | 'IR' | 'AR'>> = [
  {
    key: 'E',
    label: 'Exploit Maturity (E)',
    hint: 'Observed likelihood / public exploit maturity',
    options: [
      { value: 'X', label: 'Not Defined (X)' },
      { value: 'A', label: 'Attacked (A)' },
      { value: 'P', label: 'POC (P)' },
      { value: 'U', label: 'Unreported (U)' },
    ],
  },
  {
    key: 'CR',
    label: 'Confidentiality Req (CR)',
    hint: 'Asset criticality for confidentiality',
    options: [
      { value: 'X', label: 'Not Defined (X)' },
      { value: 'H', label: 'High (H)' },
      { value: 'M', label: 'Medium (M)' },
      { value: 'L', label: 'Low (L)' },
    ],
  },
  {
    key: 'IR',
    label: 'Integrity Req (IR)',
    hint: 'Asset criticality for integrity',
    options: [
      { value: 'X', label: 'Not Defined (X)' },
      { value: 'H', label: 'High (H)' },
      { value: 'M', label: 'Medium (M)' },
      { value: 'L', label: 'Low (L)' },
    ],
  },
  {
    key: 'AR',
    label: 'Availability Req (AR)',
    hint: 'Asset criticality for availability',
    options: [
      { value: 'X', label: 'Not Defined (X)' },
      { value: 'H', label: 'High (H)' },
      { value: 'M', label: 'Medium (M)' },
      { value: 'L', label: 'Low (L)' },
    ],
  },
];

const PRESETS: Array<{ label: string; vector: string }> = [
  { label: 'Unauth RCE / SQLi', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' },
  { label: 'Reflected XSS', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N' },
  { label: 'BOLA / IDOR', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N' },
  { label: 'Hardening Header', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N' },
];

export const Cvss4Modal: React.FC<Cvss4ModalProps> = ({
  open,
  initialVector,
  initialRationale = '',
  onClose,
  onApply,
}) => {
  const [metrics, setMetrics] = useState<Cvss4Metrics>(DEFAULT_CVSS4_METRICS);
  const [rawInput, setRawInput] = useState('');
  const [vectorError, setVectorError] = useState('');
  const [rationale, setRationale] = useState(initialRationale);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    setRationale(initialRationale);
    setVectorError('');
    if (initialVector) {
      try {
        const parsed = parseCvss4Vector(initialVector);
        setMetrics(parsed);
        setRawInput(initialVector);
        return;
      } catch {
        // fallback to defaults if incoming vector is malformed
      }
    }
    const baseEval = evaluateCvss4Metrics(DEFAULT_CVSS4_METRICS);
    setMetrics(DEFAULT_CVSS4_METRICS);
    setRawInput(baseEval.vector);
  }, [open, initialVector, initialRationale]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const currentEval = evaluateCvss4Metrics(metrics, rationale);

  const updateMetric = <K extends keyof Cvss4Metrics>(key: K, value: Cvss4Metrics[K]) => {
    const next = { ...metrics, [key]: value };
    const nextEval = evaluateCvss4Metrics(next, rationale);
    setMetrics(next);
    setRawInput(nextEval.vector);
    setVectorError('');
  };

  const handleRawVectorChange = (val: string) => {
    setRawInput(val);
    try {
      const parsed = parseCvss4Vector(val);
      setMetrics(parsed);
      setVectorError('');
    } catch (err) {
      setVectorError(err instanceof Error ? err.message : 'Invalid CVSS 4.0 vector');
    }
  };

  const handleCopyVector = async () => {
    try {
      await navigator.clipboard.writeText(currentEval.vector);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable in restricted context
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cvss4-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-4xl max-h-[90vh] flex flex-col bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4 bg-[#111827]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-md bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-400">
              <Calculator className="w-4 h-4" />
            </div>
            <div>
              <h3 id="cvss4-modal-title" className="text-sm font-semibold text-slate-100">
                CVSS v4.0 Interactive Score Calculator
              </h3>
              <p className="text-[11px] text-slate-400">
                FIRST CVSS v4.0 MacroVector &amp; severity distance scoring engine
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close CVSS 4.0 calculator"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Live Score Banner */}
        <div className="px-5 py-4 border-b border-slate-800 bg-[#0B1120] flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="flex items-baseline gap-2">
              <span className={`text-3xl font-bold font-mono tabular-nums ${SEVERITY_SCORE_TEXT[currentEval.severity]}`}>
                {currentEval.score.toFixed(1)}
              </span>
              <span className="text-xs text-slate-500 font-mono">/ 10.0</span>
            </div>
            <span className={`px-2.5 py-1 text-xs font-semibold border rounded-md ${SEVERITY_BADGE[currentEval.severity]}`}>
              {currentEval.severity}
            </span>
            <div className="text-[11px] text-slate-400 font-mono space-y-0.5">
              <div>{currentEval.nomenclature}</div>
              <div>MacroVector: {currentEval.macrovector}</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => handleRawVectorChange(preset.vector)}
                className="px-2.5 py-1 text-[11px] bg-slate-800/90 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                const resetEval = evaluateCvss4Metrics(DEFAULT_CVSS4_METRICS, '');
                setMetrics(DEFAULT_CVSS4_METRICS);
                setRawInput(resetEval.vector);
                setRationale('');
                setVectorError('');
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] bg-slate-900 hover:bg-slate-800 text-slate-400 border border-slate-700 rounded cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              Reset
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {/* Vector input + copy */}
          <div className="space-y-1.5">
            <label className="block text-[11px] font-medium text-slate-400">
              CVSS 4.0 Vector String (Live Sync)
            </label>
            <div className="flex items-center gap-2">
              <input
                value={rawInput}
                onChange={(e) => handleRawVectorChange(e.target.value)}
                spellCheck={false}
                className="flex-1 px-3 py-2 text-xs font-mono bg-[#0B1120] border border-slate-700 rounded-md text-sky-300 focus:outline-none focus:border-sky-500"
              />
              <button
                type="button"
                onClick={handleCopyVector}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            {vectorError && <p className="text-[11px] text-red-400">{vectorError}</p>}
          </div>

          {/* Exploitability Metrics */}
          <div className="space-y-2.5">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Base: Exploitability Metrics
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {EXPLOITABILITY_METRICS.map((group) => (
                <div key={group.key} className="bg-[#111827] border border-slate-800 rounded-lg p-3 space-y-2">
                  <div>
                    <div className="text-xs font-medium text-slate-200">{group.label}</div>
                    <div className="text-[11px] text-slate-500">{group.hint}</div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {group.options.map((opt) => {
                      const active = metrics[group.key] === opt.value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => updateMetric(group.key, opt.value)}
                          className={`px-2 py-1 text-[11px] rounded border cursor-pointer transition-colors ${
                            active
                              ? 'bg-sky-600/20 border-sky-500 text-sky-200 font-medium'
                              : 'bg-[#0B1120] border-slate-700 text-slate-400 hover:text-slate-200 hover:border-slate-600'
                          }`}
                        >
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Vulnerable & Subsequent Impact */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-2.5">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Base: Vulnerable System Impact
              </h4>
              <div className="space-y-2.5">
                {VULNERABLE_IMPACT_METRICS.map((group) => (
                  <div key={group.key} className="bg-[#111827] border border-slate-800 rounded-lg p-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-medium text-slate-200">{group.label}</div>
                      <div className="text-[11px] text-slate-500">{group.hint}</div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {group.options.map((opt) => {
                        const active = metrics[group.key] === opt.value;
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => updateMetric(group.key, opt.value)}
                            className={`px-2 py-1 text-[11px] rounded border cursor-pointer ${
                              active
                                ? 'bg-sky-600/20 border-sky-500 text-sky-200 font-medium'
                                : 'bg-[#0B1120] border-slate-700 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {opt.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Base: Subsequent System Impact
              </h4>
              <div className="space-y-2.5">
                {SUBSEQUENT_IMPACT_METRICS.map((group) => (
                  <div key={group.key} className="bg-[#111827] border border-slate-800 rounded-lg p-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-medium text-slate-200">{group.label}</div>
                      <div className="text-[11px] text-slate-500">{group.hint}</div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {group.options.map((opt) => {
                        const active = metrics[group.key] === opt.value;
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => updateMetric(group.key, opt.value)}
                            className={`px-2 py-1 text-[11px] rounded border cursor-pointer ${
                              active
                                ? 'bg-sky-600/20 border-sky-500 text-sky-200 font-medium'
                                : 'bg-[#0B1120] border-slate-700 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {opt.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Threat & Environmental */}
          <div className="space-y-2.5">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Threat &amp; Environmental Modifiers (Optional)
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {THREAT_ENV_METRICS.map((group) => (
                <div key={group.key} className="bg-[#111827] border border-slate-800 rounded-lg p-3 space-y-2">
                  <div>
                    <div className="text-xs font-medium text-slate-200">{group.label}</div>
                    <div className="text-[11px] text-slate-500">{group.hint}</div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {group.options.map((opt) => {
                      const active = metrics[group.key] === opt.value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => updateMetric(group.key, opt.value)}
                          className={`px-2 py-1 text-[11px] rounded border cursor-pointer ${
                            active
                              ? 'bg-sky-600/20 border-sky-500 text-sky-200 font-medium'
                              : 'bg-[#0B1120] border-slate-700 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Scoring Rationale */}
          <div className="space-y-1.5">
            <label className="block text-[11px] font-medium text-slate-400">
              Scoring Rationale (Optional Analyst Justification)
            </label>
            <input
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              placeholder={currentEval.rationale}
              className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-slate-800 bg-[#111827] flex items-center justify-between gap-4">
          <div className="text-xs text-slate-400 font-mono truncate">
            {currentEval.vector}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={Boolean(vectorError)}
              onClick={() => {
                onApply(currentEval);
                onClose();
              }}
              className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              Apply Score ({currentEval.score.toFixed(1)} · {currentEval.severity})
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
