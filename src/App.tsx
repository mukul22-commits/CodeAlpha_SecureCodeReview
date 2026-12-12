import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Archive,
  ClipboardList,
  Code2,
  FileText,
  FolderLock,
  Globe,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Package,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from './api.ts';
import { AdminLogsView } from './components/AdminLogsView.tsx';
import { ApiEvidenceReportsView } from './components/ApiEvidenceReportsView.tsx';
import { AssessmentsScopeView } from './components/AssessmentsScopeView.tsx';
import { AuthGate } from './components/AuthGate.tsx';
import { FindingsView } from './components/FindingsView.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { ScannersView } from './components/ScannersView.tsx';
import type { Assessment, AuthUser, Finding, OverviewData } from './types.ts';

type NavTab =
  | 'overview'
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

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'assessments', label: 'Assessments', icon: ClipboardList },
  { id: 'scope', label: 'Scope Manager', icon: Shield },
  { id: 'findings', label: 'Vulnerability Findings', icon: ShieldAlert },
  { id: 'sast', label: 'SAST Scanner', icon: Code2 },
  { id: 'dast', label: 'DAST Scanner', icon: Activity },
  { id: 'api', label: 'API Security', icon: Globe },
  { id: 'dependencies', label: 'Dependencies', icon: Package },
  { id: 'evidence', label: 'Evidence Vault', icon: FolderLock },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
  { id: 'logs', label: 'Audit Logs', icon: Archive },
];

export const App: React.FC = () => {
  const [authChecked, setAuthChecked] = useState(false);
  const [adminClaimed, setAdminClaimed] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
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
      const [ov, asmt, fnd] = await Promise.all([
        api.request<OverviewData>('/api/overview'),
        api.request<{ assessments: Assessment[] }>('/api/assessments'),
        api.request<{ findings: Finding[] }>('/api/findings'),
      ]);
      setOverview(ov);
      setAssessments(asmt.assessments);
      setFindings(fnd.findings);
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
      <div className="min-h-screen bg-[#0B1120] text-slate-400 flex items-center justify-center text-xs">
        Initializing AuditPro security workspace...
      </div>
    );
  }

  if (!user) {
    return <AuthGate adminClaimed={adminClaimed} onAuthenticated={handleAuthenticated} />;
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab)!;

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Left Sidebar (250px) */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-[250px] shrink-0 bg-[#0F172A] border-r border-slate-800 flex flex-col transition-transform duration-150 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-800 flex items-center justify-between">
          <span className="text-sm font-semibold tracking-tight text-slate-100 whitespace-nowrap">
            AuditPro
          </span>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-sky-500/15 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-400">
          <div className="font-medium text-slate-200">{user.username}</div>
          <div className="text-slate-500">{user.role} Role</div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 px-6 border-b border-slate-800 bg-[#0F172A]/80 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden text-slate-300 hover:text-white cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs text-slate-400 truncate">
              <span>AuditPro</span>
              <span className="mx-2 text-slate-600">/</span>
              <span className="text-slate-200 font-medium">{currentNav.label}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800/70 hover:bg-slate-800 border border-slate-700 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </header>

        <main className="flex-1 p-6 max-w-[1280px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              data={overview}
              loading={loading}
              error={error}
              onNavigate={(t) => setActiveTab(t as NavTab)}
            />
          )}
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
