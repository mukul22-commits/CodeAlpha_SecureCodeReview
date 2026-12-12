import React, { useEffect, useState } from 'react';
import { api } from '../api.ts';
import type { AuditLogEntry, AuthUser, UserRole } from '../types.ts';

interface AdminLogsViewProps {
  mode: 'settings' | 'logs';
  user: AuthUser;
}

export const AdminLogsView: React.FC<AdminLogsViewProps> = ({ mode, user }) => {
  const isAdmin = user.role === 'Admin';
  const [users, setUsers] = useState<Array<{ id: number; username: string; role: UserRole; created_at: string }>>([]);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('Tester');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const loadData = async () => {
    try {
      if (mode === 'logs') {
        const res = await api.request<{ logs: AuditLogEntry[] }>('/api/audit-logs');
        setLogs(res.logs);
      } else if (isAdmin) {
        const res = await api.request<{ users: Array<{ id: number; username: string; role: UserRole; created_at: string }> }>('/api/users');
        setUsers(res.users);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load data');
    }
  };

  useEffect(() => {
    loadData();
  }, [mode]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setMsg('');
    try {
      await api.request('/api/users', {
        method: 'POST',
        body: JSON.stringify({ username: newUser, password: newPass, role: newRole }),
      });
      setMsg(`Created ${newRole} account '${newUser}'.`);
      setNewUser('');
      setNewPass('');
      await loadData();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to create user');
    }
  };

  const handleRoleChange = async (username: string, role: UserRole) => {
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ revokedSessions: number }>(`/api/users/${encodeURIComponent(username)}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      setMsg(`Updated '${username}' role to ${role} (revoked ${res.revokedSessions} active sessions).`);
      await loadData();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to update role');
    }
  };

  const handleRevokeSessions = async (username: string) => {
    setErr('');
    setMsg('');
    try {
      const res = await api.request<{ revoked: number }>('/api/auth/revoke-sessions', {
        method: 'POST',
        body: JSON.stringify({ username }),
      });
      setMsg(`Revoked ${res.revoked} active session(s) for '${username}'.`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to revoke sessions');
    }
  };

  if (mode === 'logs') {
    return (
      <div className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Audit Logs</h2>
          <p className="text-xs text-slate-400">
            Immutable trail of authentication events, scope authorizations, scans, finding updates, and report exports.
          </p>
        </div>
        {err && <div className="p-3 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{err}</div>}
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Actor</th>
                  <th className="py-2.5 px-4 font-medium">Action</th>
                  <th className="py-2.5 px-4 font-medium">Resource</th>
                  <th className="py-2.5 px-4 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {l.created_at.slice(0, 19).replace('T', ' ')}
                    </td>
                    <td className="py-2 px-4 text-slate-200">
                      {l.actor} <span className="text-slate-500">({l.actor_role})</span>
                    </td>
                    <td className="py-2 px-4 font-mono text-sky-400">{l.action}</td>
                    <td className="py-2 px-4 font-mono text-slate-300">
                      {l.resource_type}:{l.resource_id}
                    </td>
                    <td className="py-2 px-4 text-slate-400">{l.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Settings & Role-Based Access Control</h2>
        <p className="text-xs text-slate-400">
          Current session: <strong className="text-slate-200">{user.username}</strong> ({user.role}). Viewers are read-only; Testers execute authorized scans; Admins authorize scopes and manage users.
        </p>
      </div>

      {err && <div className="p-3 bg-red-950/40 border border-red-800/60 rounded-lg text-xs text-red-200">{err}</div>}
      {msg && <div className="p-3 bg-emerald-950/40 border border-emerald-800/60 rounded-lg text-xs text-emerald-200">{msg}</div>}

      {!isAdmin ? (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 text-xs text-slate-400">
          User management is restricted to Administrator accounts.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <form onSubmit={handleCreateUser} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-100">Provision User Account</h3>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Username</label>
              <input
                required
                value={newUser}
                onChange={(e) => setNewUser(e.target.value)}
                placeholder="tester_alex"
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password (8–128 chars)</label>
              <input
                type="password"
                required
                minLength={8}
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Role</label>
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="w-full px-3 py-2 text-xs bg-[#0B1120] border border-slate-700 rounded-md text-slate-200"
              >
                <option value="Tester">Tester (Run authorized scans, manage findings)</option>
                <option value="Viewer">Viewer (Read-only)</option>
                <option value="Admin">Admin (Full authorization & user control)</option>
              </select>
            </div>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white rounded-md cursor-pointer"
            >
              Create Account
            </button>
          </form>

          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-200">
              Registered Accounts
            </div>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/50 text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Username</th>
                  <th className="py-2.5 px-4 font-medium">Role</th>
                  <th className="py-2.5 px-4 font-medium">Created</th>
                  <th className="py-2.5 px-4 font-medium text-right">Sessions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 px-4 font-mono text-slate-200">{u.username}</td>
                    <td className="py-2.5 px-4">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.username, e.target.value as UserRole)}
                        className="bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-xs text-sky-400"
                      >
                        <option value="Admin">Admin</option>
                        <option value="Tester">Tester</option>
                        <option value="Viewer">Viewer</option>
                      </select>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{u.created_at.slice(0, 10)}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => handleRevokeSessions(u.username)}
                        className="px-2 py-1 text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-300 rounded cursor-pointer"
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
