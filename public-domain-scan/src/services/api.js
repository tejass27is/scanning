// The backend URL must come from the environment — never hardcoded.
const API_BASE = import.meta.env.VITE_BACKEND_URL;
if (!API_BASE) {
  throw new Error('VITE_BACKEND_URL is not set. Create public-domain-scan/.env with VITE_BACKEND_URL=http://localhost:8000');
}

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
    const message = typeof data === 'object' && data?.detail
      ? data.detail
      : `Request failed (${res.status})`;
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
