// Lightweight reCAPTCHA v3 helper for Vite + React
let scriptPromise = null;

export function loadReCaptcha(siteKey) {
  if (!siteKey) return Promise.reject(new Error('siteKey is required'));
  if (window.grecaptcha) return Promise.resolve();

  // Reuse an in-flight load so the script tag is only injected once.
  if (scriptPromise) return scriptPromise;

  scriptPromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = `https://www.google.com/recaptcha/api.js?render=${siteKey}`;
    s.async = true;
    s.defer = true;
    s.onload = () => {
      // grecaptcha may not be ready the instant the script tag finishes;
      // wait for its ready callback before resolving.
      if (window.grecaptcha && typeof window.grecaptcha.ready === 'function') {
        window.grecaptcha.ready(resolve);
      } else {
        resolve();
      }
    };
    s.onerror = () => {
      scriptPromise = null; // allow a retry on the next call
      reject(new Error('Failed to load reCAPTCHA script'));
    };
    document.head.appendChild(s);
  });

  return scriptPromise;
}

export async function getReCaptchaToken(siteKey, action = 'submit') {
  if (!siteKey) throw new Error('reCAPTCHA site key missing');
  await loadReCaptcha(siteKey);
  if (!window.grecaptcha || typeof window.grecaptcha.execute !== 'function') {
    throw new Error('grecaptcha not available');
  }
  return window.grecaptcha.execute(siteKey, { action });
}
