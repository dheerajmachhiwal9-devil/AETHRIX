import React, { createContext, useContext, useEffect, useState } from 'react';
import api from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('aethrix_user');
    return saved ? JSON.parse(saved) : null;
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('aethrix_token');
    if (!token) {
      setLoading(false);
      return;
    }
    api
      .get('/api/auth/me')
      .then((res) => {
        setUser(res.data);
        localStorage.setItem('aethrix_user', JSON.stringify(res.data));
      })
      .catch(() => {
        localStorage.removeItem('aethrix_token');
        localStorage.removeItem('aethrix_refresh_token');
        localStorage.removeItem('aethrix_user');
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const _persistAuth = (data) => {
    localStorage.setItem('aethrix_token', data.access_token);
    if (data.refresh_token) {
      localStorage.setItem('aethrix_refresh_token', data.refresh_token);
    }
    localStorage.setItem('aethrix_user', JSON.stringify(data.user));
    setUser(data.user);
  };

  const login = async (email, password) => {
    const res = await api.post('/api/auth/login', { email, password });
    _persistAuth(res.data);
    return res.data;
  };

  const register = async (full_name, email, password) => {
    const res = await api.post('/api/auth/register', { full_name, email, password });
    _persistAuth(res.data);
    return res.data;
  };

  const logout = async () => {
    try {
      await api.post('/api/auth/logout');
    } catch {
      // ignore if token already expired
    }
    localStorage.removeItem('aethrix_token');
    localStorage.removeItem('aethrix_refresh_token');
    localStorage.removeItem('aethrix_user');
    setUser(null);
  };

  const logoutAll = async () => {
    try {
      await api.post('/api/auth/logout-all');
    } catch {
      // ignore
    }
    localStorage.removeItem('aethrix_token');
    localStorage.removeItem('aethrix_refresh_token');
    localStorage.removeItem('aethrix_user');
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, logoutAll }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
