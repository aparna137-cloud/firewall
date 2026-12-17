import React, { createContext, useContext, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { signInWithCustomSentinelToken, signOutFirebase } from '../api/firebaseClient';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => localStorage.getItem('sentinel_token'));
  const [user, setUser] = useState(() => {
    const raw = localStorage.getItem('sentinel_user');
    return raw ? JSON.parse(raw) : null;
  });
  const [loading, setLoading] = useState(Boolean(token));

  useEffect(() => {
    if (!token) {
      setLoading(false);
      return;
    }
    apiRequest('/api/profile', { token })
      .then((res) => {
        setUser(res.user);
        localStorage.setItem('sentinel_user', JSON.stringify(res.user));
      })
      .catch(() => {
        localStorage.removeItem('sentinel_token');
        localStorage.removeItem('sentinel_user');
        setToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, [token]);

  const setSession = (accessToken, userObj, firebaseCustomToken = null) => {
    localStorage.setItem('sentinel_token', accessToken);
    localStorage.setItem('sentinel_user', JSON.stringify(userObj));
    setToken(accessToken);
    setUser(userObj);
    if (firebaseCustomToken) {
      signInWithCustomSentinelToken(firebaseCustomToken).catch(() => {});
    }
  };

  const logout = async () => {
    try {
      if (token) {
        await apiRequest('/api/auth/logout', { method: 'POST', token });
      }
    } catch {
      // ignore network error on logout
    }
    await signOutFirebase();
    localStorage.removeItem('sentinel_token');
    localStorage.removeItem('sentinel_user');
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ token, user, setUser, setSession, logout, loading }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
