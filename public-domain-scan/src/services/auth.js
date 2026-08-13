export const API_BASE = import.meta.env.VITE_BACKEND_URL || 'http://localhost:8000';

function getCookie(name) {
  const cookieString = document.cookie || '';
  const cookies = cookieString.split(';').map((cookie) => cookie.trim());
  const match = cookies.find((cookie) => cookie.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.split('=')[1]) : null;
}

async function authFetch(endpoint, { method = 'GET', body } = {}) {
  const csrfToken = getCookie('csrf_token') || '';
  const headers = {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrfToken,
  };

  const requestOptions = {
    method,
    headers,
    credentials: 'include',
    body: body ? JSON.stringify(body) : undefined,
  };

  const res = await fetch(`${API_BASE}${endpoint}`, requestOptions);

  return res;
}

export async function login(email, password) {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ email, password }),
  });

  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const message = data?.detail || data?.message || `Login failed (${res.status})`;
    throw new Error(message);
  }

  if (data.requires_totp_setup || data.requires_totp_verify) {
    throw new Error(data.message || 'Additional authentication is required.');
  }

  return data;
}

export async function getProfile() {
  const res = await fetch(`${API_BASE}/auth/profile`, {
    method: 'GET',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
  });

  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const message = data?.detail || `Unable to fetch profile (${res.status})`;
    throw new Error(message);
  }

  return res.json();
}

export async function logout() {
  const csrfToken = getCookie('csrf_token') || '';
  const res = await fetch(`${API_BASE}/auth/logout`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    credentials: 'include',
  });

  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const message = data?.detail || `Logout failed (${res.status})`;
    throw new Error(message);
  }

  return res.json();
}

export function clearAuthSession() {
  // No client-side JWT storage for cookie-based auth.
}

export { authFetch };
