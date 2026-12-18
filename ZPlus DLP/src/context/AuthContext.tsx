import React, { createContext, useContext, useState, useEffect } from 'react';
import { UserAccount, UserRole } from '../types';
import { initialUsers } from '../services/mock-data';
import { apiService } from '../services/api-client';

interface AuthContextType {
  currentUser: UserAccount;
  setCurrentUser: (user: UserAccount) => void;
  switchRole: (role: UserRole) => Promise<void>;
  currentOrg: string;
  setCurrentOrg: (org: string) => void;
  isAuthenticated: boolean;
  login: (email: string, password?: string) => Promise<boolean>;
  logout: () => void;
  canPerformAction: (action: string) => boolean;
}

const ROLE_PERMISSIONS: Record<UserRole, string[]> = {
  platform_admin: ['*'],
  org_admin: [
    'policy:read', 'policy:write', 'policy:delete',
    'endpoint:read', 'endpoint:write', 'endpoint:revoke',
    'event:read',
    'alert:read', 'alert:write',
    'incident:read', 'incident:write',
    'user:read', 'user:write',
    'audit:read',
    'reports:read', 'reports:export',
    'settings:read', 'settings:write',
  ],
  soc_analyst: [
    'policy:read', 'policy:write',
    'endpoint:read', 'endpoint:sync',
    'event:read',
    'alert:read', 'alert:write',
    'incident:read', 'incident:write',
    'investigation:read', 'investigation:export',
    'reports:read', 'reports:export',
    'analytics:read',
  ],
  incident_responder: [
    'policy:read',
    'endpoint:read', 'endpoint:sync',
    'event:read',
    'alert:read', 'alert:write',
    'incident:read', 'incident:write', 'incident:contain',
    'investigation:read', 'investigation:export',
    'reports:read',
  ],
  auditor: [
    'policy:read',
    'endpoint:read',
    'event:read',
    'alert:read',
    'incident:read',
    'audit:read',
    'reports:read', 'reports:export',
    'analytics:read',
  ],
  report_viewer: [
    'dashboard:read',
    'reports:read', 'reports:export',
    'analytics:read',
  ],
};

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [currentUser, setCurrentUser] = useState<UserAccount>(() => {
    const saved = localStorage.getItem('zplus_current_user');
    return saved ? JSON.parse(saved) : initialUsers[0];
  });

  const [currentOrg, setCurrentOrg] = useState<string>('ZPlus Cybersecure HQ');
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(true);

  useEffect(() => {
    localStorage.setItem('zplus_current_user', JSON.stringify(currentUser));
  }, [currentUser]);

  useEffect(() => {
    apiService.fetchCurrentUser().then((liveUser) => {
      if (liveUser) {
        setCurrentUser(liveUser);
        setCurrentOrg(liveUser.organizationName);
        setIsAuthenticated(true);
      }
    });
  }, []);

  const switchRole = async (role: UserRole) => {
    const match = initialUsers.find(u => u.role === role);
    if (match) {
      setCurrentUser(match);
    } else {
      setCurrentUser(prev => ({ ...prev, role }));
    }
  };

  const login = async (email: string, password = ''): Promise<boolean> => {
    if (password) {
      const result = await apiService.loginWithPassword(email, password);
      if (result.live && result.user) {
        setCurrentUser(result.user);
        if (result.organizationName) setCurrentOrg(result.organizationName);
        setIsAuthenticated(true);
        return true;
      }
    }

    const found = initialUsers.find(u => u.email.toLowerCase() === email.toLowerCase());
    if (found) {
      setCurrentUser(found);
      setIsAuthenticated(true);
      return true;
    }

    setCurrentUser({
      id: `usr-${Date.now()}`,
      name: email.split('@')[0],
      email,
      role: 'soc_analyst',
      organizationId: 'org-zplus-corp',
      organizationName: currentOrg,
      status: 'active',
      mfaEnabled: true,
      lastLogin: new Date().toISOString(),
    });
    setIsAuthenticated(true);
    return true;
  };

  const logout = () => {
    apiService.clearAuthToken();
    setIsAuthenticated(false);
  };

  const canPerformAction = (action: string): boolean => {
    const permissions = ROLE_PERMISSIONS[currentUser.role] || [];
    if (permissions.includes('*')) return true;
    return permissions.includes(action);
  };

  return (
    <AuthContext.Provider
      value={{
        currentUser,
        setCurrentUser,
        switchRole,
        currentOrg,
        setCurrentOrg,
        isAuthenticated,
        login,
        logout,
        canPerformAction,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
