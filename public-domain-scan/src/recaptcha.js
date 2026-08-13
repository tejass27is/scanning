// Lightweight reCAPTCHA v3 helper for Vite + React
export function loadReCaptcha(siteKey) {
  if (!siteKey) return Promise.reject(new Error('siteKey is required'));
  if (window.grecaptcha) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = `https://www.google.com/recaptcha/api.js?render=${siteKey}`;
    s.async = true;
    s.defer = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('Failed to load reCAPTCHA script'));
    document.head.appendChild(s);
  });
}

export async function getReCaptchaToken(siteKey, action = 'submit') {
  if (!siteKey) throw new Error('reCAPTCHA site key missing');
  await loadReCaptcha(siteKey);
  if (!window.grecaptcha || !window.grecaptcha.execute) throw new Error('grecaptcha not available');
  return window.grecaptcha.execute(siteKey, { action });
}
