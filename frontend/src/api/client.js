const API_BASE = import.meta.env.VITE_API_URL || '';

export async function apiRequest(path, { method = 'GET', body, token } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  const authToken = token || localStorage.getItem('sentinel_token');
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const fallbackMsg =
      (res.status === 502 || res.status === 504) && !data.detail
        ? 'Backend server is not reachable on port 8000. Ensure backend/uvicorn is running.'
        : res.status >= 500 && !data.detail
        ? 'Backend server error (500). Check backend logs with: docker compose logs backend'
        : `Request failed (${res.status})`;
    const err = new Error(data.detail || fallbackMsg);
    err.status = res.status;
    throw err;
  }
  return data;
}
