import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { api } from '../api.ts';
import type { AuthUser } from '../types.ts';

interface AuthGateProps {
  adminClaimed: boolean;
  onAuthenticated: (token: string, user: AuthUser) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ adminClaimed, onAuthenticated }) => {
  const [mode, setMode] = useState<'setup' | 'login'>(adminClaimed ? 'login' : 'setup');
  const [username, setUsername] = useState(adminClaimed ? '' : 'mukul_admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const endpoint = mode === 'setup' ? '/api/auth/setup-admin' : '/api/auth/login';
      const data = await api.request<{ token: string; user: AuthUser }>(endpoint, {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      onAuthenticated(data.token, data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md bg-[#111827] border border-slate-800 rounded-xl p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-slate-100">AuditPro</h1>
            <p className="text-xs text-slate-400">Web Application Security Assessment Platform</p>
          </div>
        </div>

        <h2 className="text-base font-semibold text-slate-100 mb-1">
          {mode === 'setup' ? 'Claim Administrator Account' : 'Sign in to AuditPro'}
        </h2>
        <p className="text-sm text-slate-400 mb-6">
          {mode === 'setup'
            ? 'First-run setup: create the primary Administrator account to unlock assessments, scope controls, and scanners.'
            : 'Enter your AuditPro credentials. Sessions are verified server-side and held in memory.'}
        </p>

        {error && (
          <div className="mb-4 px-3.5 py-2.5 rounded-lg bg-red-950/50 border border-red-800/60 text-sm text-red-200">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
            <input
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="mukul_admin"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Password (8–128 characters)
            </label>
            <input
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter a strong password"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0B1120] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium rounded-lg bg-sky-600 hover:bg-sky-500 text-white transition-colors disabled:opacity-50 cursor-pointer"
          >
            <Lock className="w-4 h-4" />
            {submitting
              ? 'Verifying...'
              : mode === 'setup'
                ? 'Create Administrator Account'
                : 'Sign In'}
          </button>
        </form>

        {adminClaimed && (
          <p className="mt-5 text-xs text-slate-500">
            Administrator account is active. Additional Tester and Viewer accounts can be managed in Settings.
          </p>
        )}
        {!adminClaimed && (
          <button
            type="button"
            onClick={() => setMode(mode === 'setup' ? 'login' : 'setup')}
            className="mt-4 text-xs text-sky-400 hover:underline cursor-pointer"
          >
            {mode === 'setup' ? 'Already have environment ADMIN_PASSCODE? Sign in' : 'Return to first-run setup'}
          </button>
        )}
      </div>
    </div>
  );
};
