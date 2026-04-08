import axios from "axios";

const api = axios.create({
baseURL: "http://localhost:8000/api",
  headers: { "Content-Type": "application/json" },
});

// ── Request interceptor: attach token ────────────────────────
api.interceptors.request.use((config) => {
  const token = localStorage.getItem("mobile_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// ── Response interceptor: handle expired/invalid token ───────
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem("mobile_token");
      localStorage.removeItem("mobile_user");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

// ── Auth ──────────────────────────────────────────────────────
export const loginUser      = (data) => api.post("/auth/login", data);
export const registerUser   = (data) => api.post("/auth/register", data);
export const logoutUser     = ()     => api.post("/auth/logout");
export const getAuthUser    = ()     => api.get("/auth/user");
export const changePassword = (data) => api.post("/auth/change-password", data);
export const forgotPassword = (data) => api.post("/auth/forgot-password", data);

// ── User Scans ────────────────────────────────────────────────
export const getScanHistory  = ()                          => api.get("/scan/history");
export const getScanDetail   = (id)                        => api.get(`/scan/${id}`);
export const deleteScan      = (id)                        => api.delete(`/scan/${id}`);
export const validateRepo    = (data)                      => api.post("/scan/validate-repo", data);
export const updateScanRepo  = (id, data)                  => api.put(`/scan/${id}/repo`, data);
export const uploadScan      = (formData, onProgress, signal) =>
  api.post("/scan/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
    onUploadProgress: onProgress,
    signal,
  });

// ── Admin ─────────────────────────────────────────────────────
export const getAdminStats      = ()    => api.get("/admin/stats");
export const getAdminScans      = ()    => api.get("/admin/scans");
export const getAdminScanDetail = (id)  => api.get(`/admin/scans/${id}`);
export const deleteAdminScan    = (id)  => api.delete(`/admin/scans/${id}`);
export const getAdminUsers      = ()    => api.get("/admin/users");
export const getUserScans       = (uid) => api.get(`/admin/users/${uid}/scans`);

export default api;