import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { apiService } from '../services/api-client';

interface DlpContextType {
  backendStatus: 'connected' | 'mock_mode' | 'offline';
  backendLatency: number;
  lastSyncTime: string;
  refreshKey: number;
  triggerRefresh: () => void;
  globalSearchOpen: boolean;
  setGlobalSearchOpen: (open: boolean) => void;
  notification: { message: string; severity: 'success' | 'info' | 'warning' | 'error' } | null;
  notify: (message: string, severity?: 'success' | 'info' | 'warning' | 'error') => void;
  closeNotification: () => void;
}

const DlpContext = createContext<DlpContextType | undefined>(undefined);

export const DlpProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [backendStatus, setBackendStatus] = useState<'connected' | 'mock_mode' | 'offline'>('mock_mode');
  const [backendLatency, setBackendLatency] = useState<number>(12);
  const [lastSyncTime, setLastSyncTime] = useState<string>(new Date().toLocaleTimeString());
  const [refreshKey, setRefreshKey] = useState<number>(0);
  const [globalSearchOpen, setGlobalSearchOpen] = useState<boolean>(false);
  const [notification, setNotification] = useState<{ message: string; severity: 'success' | 'info' | 'warning' | 'error' } | null>(null);

  const checkHealth = useCallback(async () => {
    try {
      const res = await apiService.checkBackendHealth();
      if (res.connected) {
        setBackendStatus('connected');
        setBackendLatency(res.latencyMs);
      } else {
        setBackendStatus('mock_mode');
        setBackendLatency(8);
      }
    } catch {
      setBackendStatus('mock_mode');
      setBackendLatency(5);
    }
    setLastSyncTime(new Date().toLocaleTimeString());
  }, []);

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, [checkHealth]);

  const triggerRefresh = () => {
    setRefreshKey(prev => prev + 1);
    setLastSyncTime(new Date().toLocaleTimeString());
  };

  const notify = (message: string, severity: 'success' | 'info' | 'warning' | 'error' = 'success') => {
    setNotification({ message, severity });
  };

  const closeNotification = () => {
    setNotification(null);
  };

  // Keyboard shortcut Ctrl+K or Cmd+K to open global search
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setGlobalSearchOpen(prev => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  return (
    <DlpContext.Provider
      value={{
        backendStatus,
        backendLatency,
        lastSyncTime,
        refreshKey,
        triggerRefresh,
        globalSearchOpen,
        setGlobalSearchOpen,
        notification,
        notify,
        closeNotification,
      }}
    >
      {children}
    </DlpContext.Provider>
  );
};

export const useDlp = () => {
  const context = useContext(DlpContext);
  if (!context) {
    throw new Error('useDlp must be used within a DlpProvider');
  }
  return context;
};

