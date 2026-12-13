/**
 * External reverse proxy configuration.
 * Accessing `/` directly proxies the `target` site with full login & API support.
 */
export default {
  // Primary domain proxied at `/`
  target: 'https://venice.ai',

  // Additional subdomains & auth/API hosts routed transparently via `/__proxy/<host>/...`
  // Supports exact hostnames and leading wildcard patterns like `*.client.protect.clerk.com`.
  allowedHosts: [
    'venice.ai',
    'www.venice.ai',
    'cdn.venice.ai',
    'clerk.venice.ai',
    'accounts.venice.ai',
    'outerface.venice.ai',
    'api.venice.ai',
    'media.venice.ai',
    'amped.venice.ai',
    't.venice.ai',
    'docs.venice.ai',
    'cdn.protect.clerk.com',
    '*.client.protect.clerk.com',
  ],

  // Path prefix for proxying secondary/API subdomains on the same proxy origin
  proxyPrefix: '/__proxy',

  // Authentication & session handling (Clerk + Next.js + Venice API)
  auth: {
    // Rewrite Origin and Referer headers to match the target site
    rewriteOrigin: true,
    // Strip upstream Domain attributes and adapt SameSite/Secure for proxy host
    rewriteCookies: true,
    // Translate proxy origin <-> target origin in redirect_url params & auth payloads
    rewriteRedirectUrls: true,
    // Upgrade SameSite=Lax cookies to SameSite=None; Secure on HTTPS so iframes keep login sessions
    iframeCookieFix: true,
  },

  // Upstream response & request header adjustments
  headers: {
    stripFrameAncestors: true,
    stripHsts: true,
    stripCrossOriginPolicies: true,
    enableCorsForProxiedSubdomains: true,
    // Use a consistent non-browser UA on Venice API subdomains so Node TLS matches UA (avoids Cloudflare 403)
    // while keeping client_attestation uaHash consistent across mint and inference calls.
    apiUserAgent: 'VeniceRelay/1.0',
    apiUserAgentHosts: ['outerface.venice.ai', 'api.venice.ai'],
  },

  // Rewrite target/subdomain URLs in HTML, JS, CSS, JSON, and Next.js RSC payloads
  rewriteBodyUrls: true,

  // Inject early <head> interceptor for fetch, XHR, WebSocket, EventSource, sendBeacon,
  // window.open, dynamic DOM src/href, and document.cookie domain normalization
  injectClientInterceptor: true,

  // Proxy WebSocket upgrade requests
  websocket: true,

  // Request timeout in milliseconds (supports long-running inference / streaming)
  timeoutMs: 120000,
};
