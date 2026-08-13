const envBackendRaw = import.meta.env.VITE_BACKEND_URL;

function resolveBackend(raw) {
  if (!raw) return `${window.location.protocol}//${window.location.hostname}:8000`;
  try {
    const url = new URL(raw);
    if (['localhost', '127.0.0.1', '::1'].includes(url.hostname)) {
      url.hostname = window.location.hostname;
      // remove trailing slash
      return url.toString().replace(/\/$/, '');
    }
    return raw.replace(/\/$/, '');
  } catch (e) {
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
}

export const API_BASE = resolveBackend(envBackendRaw);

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

  // If server requests totp or other additional verification, surface it
  if (data.requires_totp_setup || data.requires_totp_verify) {
    throw new Error(data.message || 'Additional authentication is required.');
  }

  // Marketing email OTP flow: server will indicate this and frontend should
  // call sendMarketingOtp then prompt user for code verification.
  if (data.requires_marketing_email_otp) {
    return data;
  }

  return data;
}

export async function sendMarketingOtp(email) {
  const res = await fetch(`${API_BASE}/auth/send-marketing-otp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ email }),
  });

  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const message = data?.detail || data?.message || `Failed to send OTP (${res.status})`;
    throw new Error(message);
  }

  return data;
}

export async function verifyMarketingOtp(email, code) {
  const res = await fetch(`${API_BASE}/auth/verify-marketing-otp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ email, code }),
  });

  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const message = data?.detail || data?.message || `OTP verification failed (${res.status})`;
    throw new Error(message);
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
