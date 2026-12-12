import React from 'react';

interface SentinelLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showTagline?: boolean;
  compact?: boolean;
}

export const SentinelLogo: React.FC<SentinelLogoProps> = ({
  size = 'md',
  showTagline = false,
  compact = false,
}) => {
  const iconDims = size === 'lg' ? 'w-10 h-10' : size === 'sm' ? 'w-7 h-7' : 'w-8 h-8';
  const titleClass =
    size === 'lg'
      ? 'text-lg font-bold tracking-[0.12em] text-slate-100'
      : size === 'sm'
        ? 'text-xs font-bold tracking-[0.12em] text-slate-100'
        : 'text-sm font-bold tracking-[0.12em] text-slate-100';

  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <svg
        viewBox="0 0 64 64"
        fill="none"
        aria-hidden="true"
        className={`${iconDims} shrink-0`}
      >
        <rect width="64" height="64" rx="10" fill="#101722" stroke="#253243" strokeWidth="2" />
        <path
          d="M32 9L51 17.2V31.2C51 43 42.9 52 32 55C21.1 52 13 43 13 31.2V17.2L32 9Z"
          fill="#131B25"
          stroke="#2DD4FF"
          strokeWidth="2.5"
        />
        <path
          d="M32 16.5L44 21.8V30.8C44 38.8 38.7 45.1 32 47.6C25.3 45.1 20 38.8 20 30.8V21.8L32 16.5Z"
          fill="#161F2B"
          stroke="#647BFF"
          strokeWidth="1.5"
          strokeOpacity="0.75"
        />
        <circle cx="32" cy="31" r="4.5" fill="#2DD4FF" />
        <path
          d="M32 21.5V26.5M32 35.5V40.5M22.5 31H27.5M36.5 31H41.5"
          stroke="#2DD4FF"
          strokeWidth="2"
          strokeLinecap="square"
        />
      </svg>
      {!compact && (
        <div className="min-w-0">
          <div className={`${titleClass} whitespace-nowrap`}>
            SENTINEL<span className="text-[#2DD4FF]">SEC</span>
          </div>
          {showTagline && (
            <p className="text-[11px] text-slate-400 truncate">
              Intelligent Application Security. Evidence-Driven Decisions.
            </p>
          )}
        </div>
      )}
    </div>
  );
};
