import axios from 'axios';

export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') || 'http://localhost:8000';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  withCredentials: true,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('aethrix_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshPromise = null;

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    if (error.response?.status === 401 && !original?._retry && !original?.url?.includes('/api/auth/')) {
      const storedRefresh = localStorage.getItem('aethrix_refresh_token');
      if (storedRefresh) {
        original._retry = true;
        try {
          if (!refreshPromise) {
            refreshPromise = axios
              .post(`${API_BASE_URL}/api/auth/refresh`, { refresh_token: storedRefresh }, { withCredentials: true })
              .finally(() => {
                refreshPromise = null;
              });
          }
          const res = await refreshPromise;
          localStorage.setItem('aethrix_token', res.data.access_token);
          localStorage.setItem('aethrix_refresh_token', res.data.refresh_token);
          localStorage.setItem('aethrix_user', JSON.stringify(res.data.user));
          original.headers.Authorization = `Bearer ${res.data.access_token}`;
          return api(original);
        } catch {
          // Refresh failed -> clear session
        }
      }
      localStorage.removeItem('aethrix_token');
      localStorage.removeItem('aethrix_refresh_token');
      localStorage.removeItem('aethrix_user');
    }
    return Promise.reject(error);
  }
);

export default api;
