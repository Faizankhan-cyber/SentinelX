'use client';

import React from 'react';
import { Search, X } from 'lucide-react';
import { cn } from '@/lib/utils';

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  shortcut?: string;
  ariaLabel?: string;
  className?: string;
  inputRef?: React.RefObject<HTMLInputElement | null>;
  onKeyDown?: (e: React.KeyboardEvent<HTMLInputElement>) => void;
  onFocus?: () => void;
}

export function SearchInput({
  value,
  onChange,
  placeholder = 'Search...',
  shortcut,
  ariaLabel,
  className,
  inputRef,
  onKeyDown,
  onFocus,
}: SearchInputProps) {
  return (
    <label
      className={cn(
        'flex h-8.5 items-center gap-2 rounded-md px-2.5 transition-colors focus-within:border-[#b6f36b66]',
        className
      )}
      style={{
        backgroundColor: '#0c1017',
        border: '1px solid var(--line)',
        color: 'var(--muted)',
      }}
    >
      <Search size={14} className="shrink-0" />
      <input
        ref={inputRef}
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={onKeyDown}
        onFocus={onFocus}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        className="w-full min-w-0 border-0 bg-transparent text-[12px] outline-none placeholder:text-[#667180]"
        style={{ color: 'var(--text)' }}
      />
      {value ? (
        <button
          type="button"
          onClick={() => onChange('')}
          aria-label="Clear search"
          className="rounded p-0.5 transition-colors hover:text-[#e8edf4]"
          style={{ color: 'var(--muted)', background: 'transparent', border: 0 }}
        >
          <X size={12} />
        </button>
      ) : shortcut ? (
        <span
          className="mono hidden shrink-0 rounded px-1.5 py-0.5 text-[9px] sm:inline-block"
          style={{ backgroundColor: '#151b24', color: '#788392', border: '1px solid #202833' }}
        >
          {shortcut}
        </span>
      ) : null}
    </label>
  );
}
