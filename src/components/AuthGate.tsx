import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { api } from '../api.ts';
import type { AuthUser } from '../types.ts';
import { SentinelLogo } from './SentinelLogo.tsx';

interface AuthGateProps {
  adminClaimed: boolean;
  onAuthenticated: (token: string, user: AuthUser) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ adminClaimed, onAuthenticated }) => {
  const [mode, setMode] = useState<'setup' | 'login'>(adminClaimed ? 'login' : 'setup');
  const [username, setUsername] = useState(adminClaimed ? '' : 'sentinel_admin');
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
    <div className="min-h-screen bg-[#0A0E13] text-slate-100 flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md bg-[#131B25] border border-[#253243] rounded-lg p-8 shadow-2xl">
        <div className="mb-6 pb-5 border-b border-[#253243]">
          <SentinelLogo size="lg" showTagline />
        </div>

        <h2 className="text-base font-semibold text-slate-100 mb-1">
          {mode === 'setup' ? 'Initialize Administrator Account' : 'Sign in to SENTINELSEC'}
        </h2>
        <p className="text-xs text-slate-400 leading-relaxed mb-6">
          {mode === 'setup'
            ? 'First-run setup: claim the primary Administrator account to unlock scope governance, security scanning, and evidence management.'
            : 'Authenticate with your SENTINELSEC credentials. Sessions use scrypt verification and server-side RBAC enforcement.'}
        </p>

        {error && (
          <div className="mb-4 px-3.5 py-2.5 rounded-md bg-[#FF4D61]/10 border border-[#FF4D61]/40 text-xs text-[#FF4D61]">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="auth-username" className="block text-xs font-medium text-slate-300 mb-1.5">
              Username
            </label>
            <input
              id="auth-username"
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="sentinel_admin"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0A0E13] border border-[#253243] rounded-md text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-[#2DD4FF]"
            />
          </div>

          <div>
            <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              Password (8–128 characters)
            </label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              className="w-full px-3.5 py-2.5 text-sm bg-[#0A0E13] border border-[#253243] rounded-md text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-[#2DD4FF]"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-semibold rounded-md bg-[#2DD4FF] hover:bg-[#5ce0ff] text-[#0A0E13] transition-colors disabled:opacity-50 cursor-pointer"
          >
            <Lock className="w-4 h-4" />
            {submitting
              ? 'Verifying...'
              : mode === 'setup'
                ? 'Create Administrator Account'
                : 'Sign In'}
          </button>
        </form>

        <div className="mt-5 pt-4 border-t border-[#253243] flex items-center gap-2 text-[11px] text-slate-400">
          <ShieldCheck className="w-3.5 h-3.5 text-[#35C98A] shrink-0" />
          {adminClaimed ? (
            <span>Administrator claimed. Additional Tester and Viewer accounts can be provisioned in Settings & RBAC.</span>
          ) : (
            <button
              type="button"
              onClick={() => setMode(mode === 'setup' ? 'login' : 'setup')}
              className="text-[#2DD4FF] hover:underline cursor-pointer text-left"
            >
              {mode === 'setup' ? 'Using environment ADMIN_PASSCODE? Sign in' : 'Return to first-run Administrator setup'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
