// Backend URL: prefer environment override, otherwise construct one that
// matches the current page hostname so requests remain host-consistent
// (avoids issues when using 127.0.0.1 vs localhost during development).
const envBackendRaw = import.meta.env.VITE_BACKEND_URL;

function resolveBackend(raw) {
  if (!raw) return `${window.location.protocol}//${window.location.hostname}:8000`;
  try {
    const url = new URL(raw);
    if (['localhost', '127.0.0.1', '::1'].includes(url.hostname)) {
      url.hostname = window.location.hostname;
      return url.toString().replace(/\/$/, '');
    }
    return raw.replace(/\/$/, '');
  } catch (e) {
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
}

const API_BASE = resolveBackend(envBackendRaw);

const isValidDomain = (value) => {
  if (!value || typeof value !== 'string') return false;
  const trimmed = value.trim().toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/.test(trimmed);
};

async function request(endpoint, { method = 'GET', body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  const res = await fetch(`${API_BASE}${endpoint}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json')
    ? await res.json().catch(() => null)
    : await res.text().catch(() => null);

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    const detail = typeof data === 'object' && data ? data.detail : null;
    if (typeof detail === 'string' && detail) {
      message = detail;
    } else if (detail && typeof detail === 'object') {
      // Never surface an object as a message (e.g. "[object Object]");
      // prefer readable fields, fall back to a generic message.
      message = detail.message || detail.error || `Request failed (${res.status})`;
    }
    throw new Error(message);
  }

  return data;
}

export async function scanPublicDomain(domain, recaptchaToken) {
  if (!isValidDomain(domain)) {
    throw new Error('Invalid domain provided for scan.');
  }
  const body = { domain: domain.trim().toLowerCase() };
  if (recaptchaToken) body.recaptcha_token = recaptchaToken;
  return request('/public/scan', {
    method: 'POST',
    body,
  });
}

export async function getPublicScanStatus(domain) {
  if (!isValidDomain(domain)) {
    throw new Error('Invalid domain specified in scan status request.');
  }
  const normalizedDomain = domain.trim().toLowerCase();
  const response = await request(`/public/scan-status?domain=${encodeURIComponent(normalizedDomain)}`);
  if (response && response.progress != null) {
    response.progress = Number(response.progress);
  }
  return response;
}

export async function getPublicDomainOverview(domain) {
  if (!isValidDomain(domain)) {
    throw new Error('Invalid domain specified in overview request.');
  }
  const normalizedDomain = domain.trim().toLowerCase();
  return request(`/public/domain-overview?domain=${encodeURIComponent(normalizedDomain)}`);
}

export async function sendPublicScanReport(domain, firstName, lastName, email, recaptchaToken) {
  if (!isValidDomain(domain)) {
    throw new Error('Invalid domain provided for report request.');
  }
  const body = { domain, first_name: firstName, last_name: lastName, email };
  if (recaptchaToken) body.recaptcha_token = recaptchaToken;
  return request('/public/send-report', {
    method: 'POST',
    body,
  });
}
