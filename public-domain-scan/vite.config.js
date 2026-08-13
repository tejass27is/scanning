import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  // Security headers sent on every response from the Vite dev/preview servers.
  // Keep in sync with the <meta http-equiv="Content-Security-Policy"> tag in
  // index.html (both apply, so they must agree) and with the backend's
  // security_headers_middleware in Scanner-Backend/app/main.py.
  //
  // Production note: real deployments must send the same headers at the edge
  // (nginx / Netlify `_headers` / Cloudflare / etc.). Vite only controls the
  // dev and preview servers — it cannot set headers on your production host.

  // The backend origin for connect-src comes ONLY from the environment.
  // Vite does not put .env values on process.env for the config file, so load
  // them explicitly with loadEnv(). No hardcoded URLs — if VITE_BACKEND_URL is
  // missing, connect-src only allows same-origin (matching api.js, which also
  // refuses to run without VITE_BACKEND_URL).
  const env = loadEnv(mode, process.cwd(), '');
  const backendEnv = env.VITE_BACKEND_URL || process.env.VITE_BACKEND_URL || '';
  let backendOrigin = '';
  if (backendEnv) {
    try {
      backendOrigin = new URL(backendEnv).origin;
    } catch (e) {
      backendOrigin = '';
    }
  }
  if (!backendOrigin) {
    console.warn(
      '[vite.config] VITE_BACKEND_URL is not set or invalid — CSP connect-src will only allow same-origin. ' +
      'Set VITE_BACKEND_URL in public-domain-scan/.env so the browser is allowed to call the API.',
    );
  }
  // Note: avoid IPv6-literal sources like http://[::1]:8000 — Chromium treats
  // them as invalid CSP sources and logs "invalid source" warnings.
  const connectTargets = backendOrigin ? `'self' ${backendOrigin}` : `'self'`;

  const SECURITY_HEADERS = {
    // Dev/preview only: never cache responses so a browser can never keep
    // serving a page with an outdated Content-Security-Policy (which caused
    // "connect-src ... violated" errors after config changes).
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), fullscreen=()',
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
    // The sha256 hash below allows the single inline script that @vitejs/plugin-react
    // injects in dev mode (the React Fast Refresh preamble). Without it the browser
    // blocks the inline script and the app fails to mount -> blank page.
    // If you upgrade @vitejs/plugin-react and the preamble changes, regenerate the
    // hash: curl -s http://localhost:5173/ | <extract the <script type=module> block>
    // then sha256 + base64 it, and update BOTH this header and the <meta> tag below.
    //
    // www.google.com / www.gstatic.com are required for reCAPTCHA v3 (its script,
    // hidden frame, and the badge image). These are fixed Google endpoints that
    // reCAPTCHA itself requires — not app URLs.
    'Content-Security-Policy': `default-src 'self'; script-src 'self' 'sha256-Z2/iFzh9VMlVkEOar1f/oSHWwQk3ve1qk/C2WdsC4Xk=' https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline' https://www.gstatic.com; img-src 'self' data: https://www.google.com https://www.gstatic.com; connect-src ${connectTargets} https://www.google.com; frame-src https://www.google.com; frame-ancestors 'none'; base-uri 'self';`,
  };

  return {
    plugins: [react()],
    server: {
      port: 5173,
      host: '0.0.0.0',
      headers: SECURITY_HEADERS,
    },
    preview: {
      port: 5173,
      host: '0.0.0.0',
      headers: SECURITY_HEADERS,
    },
  };
});
