/**
 * @fileoverview SECUREGUARD Enterprise Top Navigation Bar
 * Soft mint green pastel top navigation with search trigger, telemetry pill, and user profile.
 */

import React, { useState, useEffect } from 'react';
import { useAuthStore } from '../store/authStore';
import { 
  Search, 
  Bell, 
  ShieldCheck, 
  LogOut, 
  Radio, 
  User, 
  Activity,
  CheckCircle2
} from 'lucide-react';
import api from '../services/api';

interface TopNavProps {
  onOpenSearch: () => void;
  onOpenNotifications: () => void;
  unreadNotificationsCount: number;
}

export const TopNav: React.FC<TopNavProps> = ({
  onOpenSearch,
  onOpenNotifications,
  unreadNotificationsCount
}) => {
  const { user, logout } = useAuthStore();
  const [wsConnected, setWsConnected] = useState(true);

  useEffect(() => {
    // Check WebSocket connectivity
    try {
      const wsUrl = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`;
      const ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onerror = () => setWsConnected(false);
      return () => ws.close();
    } catch (e) {
      setWsConnected(false);
      return undefined;
    }
  }, []);

  const getGreeting = () => {
    const hour = new Date().getHours();
    if (hour < 12) return 'Good morning';
    if (hour < 18) return 'Good afternoon';
    return 'Good evening';
  };

  return (
    <header className="sticky top-0 z-30 flex h-16 w-full items-center justify-between border-b border-slate-200 bg-white/90 px-6 backdrop-blur-md shadow-2xs">
      {/* Search Trigger Button */}
      <div className="flex items-center gap-4 flex-1 max-w-xl">
        <button
          onClick={onOpenSearch}
          className="flex items-center gap-3 w-full rounded-xl border border-slate-200 bg-slate-50/80 px-3.5 py-2 text-sm text-slate-500 shadow-2xs hover:border-emerald-300 hover:bg-white hover:text-slate-800 transition-all"
        >
          <Search className="h-4 w-4 text-slate-400" />
          <span className="flex-1 text-left text-xs sm:text-sm truncate">Search incidents, threats, CVEs, assets, IOCs...</span>
          <kbd className="hidden sm:inline-flex items-center gap-1 rounded bg-emerald-50/80 px-2 py-0.5 text-[11px] font-mono text-emerald-700 border border-emerald-200">
            ⌘K
          </kbd>
        </button>
      </div>

      {/* Right Action Icons & Profile */}
      <div className="flex items-center gap-4">
        {/* Live Telemetry Status Pill */}
        <div className="hidden md:flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50/80 px-3 py-1 text-xs">
          <span className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-amber-500'}`} />
          <span className="font-mono text-emerald-800 font-medium">
            {wsConnected ? 'SOC Live Telemetry' : 'Telemetry Polling'}
          </span>
        </div>

        {/* Notifications Bell */}
        <button
          type="button"
          onClick={onOpenNotifications}
          aria-label="Open notifications center"
          className="relative rounded-xl p-2 text-slate-500 hover:bg-emerald-50 hover:text-emerald-700 transition-colors focus:outline-none focus:ring-2 focus:ring-emerald-400"
          title="Notifications Center"
        >
          <Bell className="h-5 w-5" aria-hidden="true" />
          {unreadNotificationsCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 flex h-5 w-5 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white shadow-sm">
              {unreadNotificationsCount > 99 ? '99+' : unreadNotificationsCount}
            </span>
          )}
        </button>

        <div className="h-6 w-px bg-slate-200" />

        {/* User Role Badge & Profile */}
        {user && (
          <div className="flex items-center gap-3">
            <div className="text-right hidden sm:block">
              <div className="text-sm font-semibold text-slate-900 leading-tight">
                {user.firstName || ''} {user.lastName || ''}
              </div>
              <div className="text-[11px] font-medium text-emerald-600 leading-tight">
                {user.role}
              </div>
            </div>

            <div
              aria-hidden="true"
              className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-100 via-teal-50 to-emerald-50 border border-emerald-200/80 shadow-2xs ring-2 ring-emerald-100/60 text-xs font-bold text-emerald-700"
            >
              {`${(user.firstName || '').trim().charAt(0)}${(user.lastName || '').trim().charAt(0)}`.toUpperCase() || 'U'}
            </div>

            <button
              type="button"
              onClick={() => logout()}
              aria-label="Sign out"
              className="rounded-xl p-2 text-slate-400 hover:bg-rose-50 hover:text-rose-600 transition-colors ml-1 focus:outline-none focus:ring-2 focus:ring-rose-400"
              title="Sign Out"
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </header>
  );
};
