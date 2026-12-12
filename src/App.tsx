import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Archive,
  BarChart3,
  ChevronRight,
  ClipboardList,
  Code2,
  Cpu,
  FileText,
  FolderLock,
  GitCompare,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Package,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
  Workflow,
  X,
} from 'lucide-react';
import { api } from './api.ts';
import { AdminLogsView } from './components/AdminLogsView.tsx';
import { ApiEvidenceReportsView } from './components/ApiEvidenceReportsView.tsx';
import { AssessmentCompareView } from './components/AssessmentCompareView.tsx';
import { AssessmentsScopeView } from './components/AssessmentsScopeView.tsx';
import { AuthGate } from './components/AuthGate.tsx';
import { ExecutiveAnalyticsView } from './components/ExecutiveAnalyticsView.tsx';
import { FindingsView } from './components/FindingsView.tsx';
import { LifecycleManagementView } from './components/LifecycleManagementView.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { RiskIntelligenceView } from './components/RiskIntelligenceView.tsx';
import { ScannerIntelligenceView } from './components/ScannerIntelligenceView.tsx';
import { ScannersView } from './components/ScannersView.tsx';
import type {
  Assessment,
  AuditLogEntry,
  AuthUser,
  DoctorReport,
  Finding,
  GlobalSearchResponse,
  OverviewData,
} from './types.ts';

type NavTab =
  | 'overview'
  | 'risk-intel'
  | 'compare'
  | 'lifecycle'
  | 'scanner-intel'
  | 'analytics'
  | 'assessments'
  | 'scope'
  | 'findings'
  | 'sast'
  | 'dast'
  | 'api'
  | 'dependencies'
  | 'evidence'
  | 'reports'
  | 'history'
  | 'settings'
  | 'logs';

interface NavGroup {
  group: string;
  items: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    group: 'Command & Intelligence',
    items: [
      { id: 'overview', label: 'Command Center', icon: LayoutDashboard },
      { id: 'risk-intel', label: 'Risk Intelligence', icon: Target },
      { id: 'compare', label: 'Assessment Compare', icon: GitCompare },
      { id: 'lifecycle', label: 'Lifecycle & SLA', icon: Workflow },
      { id: 'scanner-intel', label: 'Scanner Intelligence', icon: Cpu },
      { id: 'analytics', label: 'Executive Analytics', icon: BarChart3 },
    ],
  },
  {
    group: 'Assessments & Triage',
    items: [
      { id: 'assessments', label: 'Assessments', icon: ClipboardList },
      { id: 'scope', label: 'Scope Manager', icon: Shield },
      { id: 'findings', label: 'Findings', icon: ShieldAlert },
    ],
  },
  {
    group: 'Scanners & Attack Surface',
    items: [
      { id: 'sast', label: 'SAST Scanner', icon: Code2 },
      { id: 'dast', label: 'DAST Scanner', icon: Activity },
      { id: 'api', label: 'API Security', icon: Globe },
      { id: 'dependencies', label: 'Dependencies', icon: Package },
      { id: 'history', label: 'Scan History', icon: History },
    ],
  },
  {
    group: 'Governance & Reporting',
    items: [
      { id: 'evidence', label: 'Evidence Vault', icon: FolderLock },
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'logs', label: 'Audit Logs', icon: Archive },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export const App: React.FC = () => {
  const [authChecked, setAuthChecked] = useState(false);
  const [adminClaimed, setAdminClaimed] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [focusFindingId, setFocusFindingId] = useState<string>('');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Global Quick Search
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<GlobalSearchResponse | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .request<{ adminClaimed: boolean; user: AuthUser | null }>('/api/auth/status')
      .then((res) => {
        setAdminClaimed(res.adminClaimed);
        setUser(res.user);
      })
      .catch(() => {})
      .finally(() => setAuthChecked(true));
  }, []);

  const refreshWorkspace = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError('');
    try {
      const [ov, asmt, fnd, logsRes, docRes] = await Promise.all([
        api.request<OverviewData>('/api/overview'),
        api.request<{ assessments: Assessment[] }>('/api/assessments'),
        api.request<{ findings: Finding[] }>('/api/findings'),
        api.request<{ logs: AuditLogEntry[] }>('/api/audit-logs').catch(() => ({ logs: [] })),
        api.request<DoctorReport>('/api/scanners/doctor').catch(() => null),
      ]);
      setOverview(ov);
      setAssessments(asmt.assessments);
      setFindings(fnd.findings);
      setAuditLogs(logsRes.logs);
      setDoctor(docRes);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load workspace');
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshWorkspace();
    }
  }, [user, refreshWorkspace]);

  useEffect(() => {
    const q = searchQuery.trim();
    if (!user || q.length < 2) {
      setSearchResults(null);
      return;
    }
    const timer = setTimeout(() => {
      api
        .request<GlobalSearchResponse>(`/api/search?q=${encodeURIComponent(q)}`)
        .then((res) => {
          setSearchResults(res);
          setSearchOpen(true);
        })
        .catch(() => setSearchResults(null));
    }, 180);
    return () => clearTimeout(timer);
  }, [searchQuery, user]);

  const handleAuthenticated = (token: string, nextUser: AuthUser) => {
    api.setToken(token);
    setAdminClaimed(true);
    setUser(nextUser);
  };

  const handleLogout = async () => {
    try {
      await api.request('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    api.setToken('');
    setUser(null);
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#070B14] text-slate-400 flex items-center justify-center text-xs">
        Initializing AuditPro security workspace...
      </div>
    );
  }

  if (!user) {
    return <AuthGate adminClaimed={adminClaimed} onAuthenticated={handleAuthenticated} />;
  }

  const currentNav = ALL_NAV_ITEMS.find((n) => n.id === activeTab) || ALL_NAV_ITEMS[0];
  const openFindingsCount = findings.filter((f) => !['Fixed', 'Retested', 'False Positive'].includes(f.validation_status)).length;

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/70 backdrop-blur-xs z-30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Left Sidebar (256px) */}
      <aside
        aria-label="Primary Sidebar Navigation"
        className={`fixed lg:static inset-y-0 left-0 z-40 w-[256px] shrink-0 bg-[#0B1120] border-r border-slate-800/80 flex flex-col transition-transform duration-150 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-md bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
            </div>
            <span className="text-sm font-semibold tracking-tight text-slate-100 whitespace-nowrap">
              AuditPro
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100 rounded-md cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.group}>
              <div className="px-3 mb-1.5 text-[11px] font-medium text-slate-500 tracking-wide">
                {group.group}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  const showCount = item.id === 'findings' && openFindingsCount > 0;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setActiveTab(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`group w-full flex items-center justify-between gap-2 px-3 py-2 text-xs font-medium rounded-md transition-colors duration-150 cursor-pointer whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                        active
                          ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/25'
                          : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 transition-colors ${
                            active ? 'text-cyan-400' : 'text-slate-500 group-hover:text-slate-300'
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {showCount && (
                        <span className="font-mono tabular-nums text-[11px] text-slate-400 group-hover:text-slate-200">
                          {openFindingsCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800/80 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-slate-200 truncate">{user.username}</div>
            <div className="text-[11px] text-slate-500 truncate">{user.role} Access</div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            title="Sign Out"
            aria-label="Sign Out"
            className="p-2 text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 rounded-md transition-colors cursor-pointer shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 px-4 lg:px-6 border-b border-slate-800/80 bg-[#0B1120]/90 backdrop-blur-xs sticky top-0 z-20 flex items-center justify-between gap-3 lg:gap-6">
          {/* Zone 1: Breadcrumb context */}
          <div className="flex items-center gap-2.5 min-w-0 shrink-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 text-slate-300 hover:text-white rounded-md cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
            >
              <Menu className="w-5 h-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-xs text-slate-400 min-w-0">
              <button
                type="button"
                onClick={() => setActiveTab('overview')}
                className="hover:text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                AuditPro
              </button>
              <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
              <span className="text-slate-100 font-medium truncate max-w-[120px] sm:max-w-none">{currentNav.label}</span>
            </nav>
          </div>

          {/* Zone 2: Global Search across Assessments, Findings, Scans & Evidence */}
          <div className="relative flex-1 max-w-md hidden sm:block">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5 pointer-events-none" />
            <input
              type="search"
              aria-label="Global workspace search"
              value={searchQuery}
              onFocus={() => {
                if (searchResults) setSearchOpen(true);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setSearchOpen(false);
                }
              }}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                if (e.target.value.trim().length < 2) setSearchOpen(false);
              }}
              placeholder="Search findings, CWEs, assessments, scans..."
              className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#070B14] border border-slate-800 focus:border-cyan-500/60 focus:outline-none rounded-md text-slate-100 placeholder:text-slate-500"
            />
            {searchOpen && searchResults && (
              <div className="absolute left-0 right-0 mt-1.5 bg-[#0F172A] border border-slate-700 rounded-lg shadow-2xl z-50 max-h-96 overflow-y-auto p-2 text-xs space-y-2">
                <div className="flex items-center justify-between px-2 py-1 border-b border-slate-800 text-[11px] text-slate-400">
                  <span>Results for &ldquo;{searchResults.query}&rdquo;</span>
                  <button
                    type="button"
                    onClick={() => setSearchOpen(false)}
                    className="text-slate-400 hover:text-slate-100 cursor-pointer"
                  >
                    Close
                  </button>
                </div>
                {searchResults.assessments.length === 0 &&
                searchResults.findings.length === 0 &&
                searchResults.scans.length === 0 &&
                searchResults.evidence.length === 0 ? (
                  <div className="p-3 text-center text-slate-500">No matching records in SQLite workspace.</div>
                ) : (
                  <>
                    {searchResults.findings.length > 0 && (
                      <div>
                        <div className="px-2 py-1 text-[10px] font-mono uppercase text-cyan-400">Findings</div>
                        {searchResults.findings.map((f) => (
                          <button
                            key={f.id}
                            type="button"
                            onClick={() => {
                              setFocusFindingId(f.id);
                              setActiveTab('findings');
                              setSearchOpen(false);
                            }}
                            className="w-full text-left px-2 py-1.5 rounded hover:bg-slate-800/70 flex items-center justify-between gap-2 cursor-pointer"
                          >
                            <span className="truncate text-slate-100">{f.title}</span>
                            <span className="font-mono text-[11px] text-slate-400 shrink-0">
                              {f.id} · {f.cwe_id}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                    {searchResults.assessments.length > 0 && (
                      <div>
                        <div className="px-2 py-1 text-[10px] font-mono uppercase text-cyan-400">Assessments</div>
                        {searchResults.assessments.map((a) => (
                          <button
                            key={a.id}
                            type="button"
                            onClick={() => {
                              setActiveTab('assessments');
                              setSearchOpen(false);
                            }}
                            className="w-full text-left px-2 py-1.5 rounded hover:bg-slate-800/70 flex items-center justify-between gap-2 cursor-pointer"
                          >
                            <span className="truncate text-slate-100">{a.name}</span>
                            <span className="font-mono text-[11px] text-slate-400 shrink-0">{a.id}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    {searchResults.scans.length > 0 && (
                      <div>
                        <div className="px-2 py-1 text-[10px] font-mono uppercase text-cyan-400">Scan Jobs</div>
                        {searchResults.scans.map((s) => (
                          <button
                            key={s.id}
                            type="button"
                            onClick={() => {
                              setActiveTab('scanner-intel');
                              setSearchOpen(false);
                            }}
                            className="w-full text-left px-2 py-1.5 rounded hover:bg-slate-800/70 flex items-center justify-between gap-2 cursor-pointer"
                          >
                            <span className="truncate text-slate-100">{s.scanner} · {s.target}</span>
                            <span className="font-mono text-[11px] text-slate-400 shrink-0">{s.id}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    {searchResults.evidence.length > 0 && (
                      <div>
                        <div className="px-2 py-1 text-[10px] font-mono uppercase text-cyan-400">Evidence Vault</div>
                        {searchResults.evidence.map((ev) => (
                          <button
                            key={ev.id}
                            type="button"
                            onClick={() => {
                              setActiveTab('evidence');
                              setSearchOpen(false);
                            }}
                            className="w-full text-left px-2 py-1.5 rounded hover:bg-slate-800/70 flex items-center justify-between gap-2 cursor-pointer"
                          >
                            <span className="truncate text-slate-100">{ev.title}</span>
                            <span className="font-mono text-[11px] text-slate-400 shrink-0">{ev.id}</span>
                          </button>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Zone 3: Primary Header Action */}
          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden xl:inline text-xs text-slate-400 mr-1">
              {user.username} · <span className="text-slate-300">{user.role}</span>
            </span>
            <button
              type="button"
              onClick={refreshWorkspace}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">Sync Data</span>
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-5 lg:p-6 max-w-[1400px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              data={overview}
              assessments={assessments}
              findings={findings}
              auditLogs={auditLogs}
              doctor={doctor}
              user={user}
              loading={loading}
              error={error}
              onRefresh={refreshWorkspace}
              onNavigate={(t) => setActiveTab(t as NavTab)}
            />
          )}
          {activeTab === 'risk-intel' && (
            <RiskIntelligenceView
              assessments={assessments}
              onInspectFinding={(fid) => {
                setFocusFindingId(fid);
                setActiveTab('findings');
              }}
              onNavigate={(t) => setActiveTab(t as NavTab)}
            />
          )}
          {activeTab === 'compare' && <AssessmentCompareView assessments={assessments} />}
          {activeTab === 'lifecycle' && (
            <LifecycleManagementView user={user} assessments={assessments} onRefresh={refreshWorkspace} />
          )}
          {activeTab === 'scanner-intel' && (
            <ScannerIntelligenceView assessments={assessments} onNavigate={(t) => setActiveTab(t as NavTab)} />
          )}
          {activeTab === 'analytics' && <ExecutiveAnalyticsView />}
          {(activeTab === 'assessments' || activeTab === 'scope') && (
            <AssessmentsScopeView
              mode={activeTab}
              user={user}
              assessments={assessments}
              onRefresh={refreshWorkspace}
            />
          )}
          {activeTab === 'findings' && (
            <FindingsView
              user={user}
              assessments={assessments}
              findings={findings}
              initialSelectedId={focusFindingId}
              onRefresh={refreshWorkspace}
            />
          )}
          {(activeTab === 'sast' ||
            activeTab === 'dast' ||
            activeTab === 'dependencies' ||
            activeTab === 'history') && (
            <ScannersView
              mode={activeTab}
              user={user}
              assessments={assessments}
              onRefresh={refreshWorkspace}
            />
          )}
          {(activeTab === 'api' || activeTab === 'evidence' || activeTab === 'reports') && (
            <ApiEvidenceReportsView mode={activeTab} user={user} assessments={assessments} />
          )}
          {(activeTab === 'settings' || activeTab === 'logs') && (
            <AdminLogsView mode={activeTab} user={user} />
          )}
        </main>
      </div>
    </div>
  );
};

export default App;
