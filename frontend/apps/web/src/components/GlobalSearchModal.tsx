/**
 * @fileoverview SECUREGUARD Global Search Dialog Modal
 * Soft mint green pastel instant universal search across all 10 domain collections with direct record navigation.
 */

import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Flame, ShieldAlert, Bug, Server, Bell, User, FileText, ArrowRight, Loader2 } from 'lucide-react';
import api from '../services/api';

interface GlobalSearchModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const GlobalSearchModal: React.FC<GlobalSearchModalProps> = ({ isOpen, onClose }) => {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (isOpen) {
      setTimeout(() => inputRef.current?.focus(), 50);
    } else {
      setQuery('');
      setResults([]);
    }
  }, [isOpen]);

  // Handle Ctrl+K
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        if (isOpen) onClose();
        else onClose(); // parent handles toggle
      }
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Debounced Search API query
  useEffect(() => {
    if (!query || query.trim().length < 2) {
      setResults([]);
      return;
    }

    const timer = setTimeout(async () => {
      setIsLoading(true);
      try {
        const res = await api.get(`/search?q=${encodeURIComponent(query)}`);
        setResults(res.data.data.results || []);
      } catch (err) {
        setResults([]);
      } finally {
        setIsLoading(false);
      }
    }, 200);

    return () => clearTimeout(timer);
  }, [query]);

  if (!isOpen) return null;

  const getEntityIcon = (type: string) => {
    switch (type) {
      case 'incident': return <Flame className="h-4 w-4 text-orange-500" />;
      case 'threat': return <ShieldAlert className="h-4 w-4 text-rose-500" />;
      case 'vulnerability': return <Bug className="h-4 w-4 text-amber-500" />;
      case 'asset': return <Server className="h-4 w-4 text-sky-500" />;
      case 'alert': return <Bell className="h-4 w-4 text-emerald-600" />;
      case 'user': return <User className="h-4 w-4 text-emerald-500" />;
      default: return <FileText className="h-4 w-4 text-slate-400" />;
    }
  };

  const handleSelect = (link: string) => {
    onClose();
    navigate(link);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global security search"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 p-4 bg-slate-900/40 backdrop-blur-xs animate-fadeIn"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden"
      >
        {/* Search Input Bar */}
        <div className="flex items-center gap-3 border-b border-slate-200 px-4 py-3.5">
          <Search className="h-5 w-5 text-slate-400" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            aria-label="Search incidents, threats, CVEs, assets, alerts"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search across all incidents, threats, CVEs, assets, alerts..."
            className="flex-1 bg-transparent text-sm text-slate-900 placeholder-slate-400 focus:outline-none"
          />
          {isLoading ? (
            <Loader2 className="h-4 w-4 text-emerald-600 animate-spin" />
          ) : (
            <span className="text-[11px] font-mono text-slate-400">ESC to exit</span>
          )}
        </div>

        {/* Results List */}
        <div className="max-h-96 overflow-y-auto p-2">
          {query.trim().length >= 2 && results.length === 0 && !isLoading && (
            <div className="py-8 text-center text-sm text-slate-500">
              No matching security records found for "<span className="text-slate-800 font-medium">{query}</span>"
            </div>
          )}

          {query.trim().length < 2 && (
            <div className="py-8 text-center text-xs text-slate-500 space-y-1">
              <p>Type at least 2 characters to search across enterprise security logs & databases.</p>
              <p className="text-[11px] text-slate-400">Examples: <code className="text-emerald-600 font-mono">INC-2026</code>, <code className="text-emerald-600 font-mono">CVE-2024</code>, <code className="text-emerald-600 font-mono">Ransomware</code>, <code className="text-emerald-600 font-mono">AST-SRV</code></p>
            </div>
          )}

          {results.map((item) => (
            <button
              key={`${item.entityType}-${item.id}`}
              onClick={() => handleSelect(item.link)}
              className="flex items-center justify-between w-full rounded-xl p-3 text-left hover:bg-emerald-50/50 transition-colors group"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="p-2 rounded-lg bg-slate-50 border border-slate-200">
                  {getEntityIcon(item.entityType)}
                </div>
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-900 truncate group-hover:text-emerald-700 transition-colors">
                    {item.title}
                  </div>
                  <div className="text-xs text-slate-500 truncate">
                    {item.subtitle}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <span className="rounded-full px-2.5 py-0.5 text-[10px] font-mono uppercase bg-emerald-50 text-emerald-700 border border-emerald-200">
                  {item.badge}
                </span>
                <ArrowRight className="h-4 w-4 text-slate-400 group-hover:text-emerald-700 transition-colors" />
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
export default GlobalSearchModal;
