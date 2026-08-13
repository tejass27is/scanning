import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Security headers sent on every response from the Vite dev/preview servers.
// Keep in sync with the <meta http-equiv="Content-Security-Policy"> tag in
// index.html (both apply, so they must agree) and with the backend's
// security_headers_middleware in Scanner-Backend/app/main.py.
//
// Production note: real deployments must send the same headers at the edge
// (nginx / Netlify `_headers` / Cloudflare / etc.). Vite only controls the
// dev and preview servers — it cannot set headers on your production host.
const SECURITY_HEADERS = (() => {
  // Allow the dev server to include a specific backend origin when provided
  // via VITE_BACKEND_URL. Fall back to development-friendly local origins.
  const backendEnv = process.env.VITE_BACKEND_URL || '';
  let backendOrigin = null;
  try {
    if (backendEnv) {
      backendOrigin = new URL(backendEnv).origin;
    }
  } catch (e) {
    backendOrigin = null;
  }
  const connectTargets = backendOrigin
    ? `\'self\' ${backendOrigin}`
    : `\'self\' http://127.0.0.1:8000 http://[::1]:8000`;

  return {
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
  'Content-Security-Policy': `default-src 'self'; script-src 'self' 'sha256-Z2/iFzh9VMlVkEOar1f/oSHWwQk3ve1qk/C2WdsC4Xk='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src ${connectTargets}; frame-ancestors 'none'; base-uri 'self';`,
  };
})();

export default defineConfig({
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
});
