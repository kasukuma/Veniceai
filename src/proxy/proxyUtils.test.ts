import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildClientInterceptorScript,
  getProxyOrigin,
  injectIntoHtml,
  isAllowedHost,
  isPrivateOrLoopbackHost,
  normalizeProxyConfig,
  resolveUpstreamTarget,
  rewriteFlightStream,
  rewriteLocationHeader,
  rewriteRequestBodyRedirectUrls,
  rewriteSetCookieHeader,
  rewriteTextUrls,
  sanitizeContentSecurityPolicy,
} from './proxyUtils.ts';

const baseConfig = normalizeProxyConfig({
  target: 'https://venice.ai',
  allowedHosts: [
    'venice.ai',
    'clerk.venice.ai',
    'outerface.venice.ai',
    'accounts.venice.ai',
    '*.client.protect.clerk.com',
  ],
  proxyPrefix: '/__proxy',
});

test('SSRF protection rejects loopback, private IPs, and disallowed hosts', () => {
  assert.equal(isPrivateOrLoopbackHost('localhost'), true);
  assert.equal(isPrivateOrLoopbackHost('127.0.0.1'), true);
  assert.equal(isPrivateOrLoopbackHost('169.254.169.254'), true);
  assert.equal(isPrivateOrLoopbackHost('10.0.0.1'), true);
  assert.equal(isPrivateOrLoopbackHost('192.168.1.10'), true);
  assert.equal(isPrivateOrLoopbackHost('172.16.0.5'), true);
  assert.equal(isPrivateOrLoopbackHost('::1'), true);
  assert.equal(isPrivateOrLoopbackHost('venice.ai'), false);

  assert.equal(isAllowedHost('clerk.venice.ai', baseConfig.allowedHosts), true);
  assert.equal(
    isAllowedHost('1-abc.client.protect.clerk.com', baseConfig.allowedHosts),
    true
  );
  assert.equal(isAllowedHost('evil.example.com', baseConfig.allowedHosts), false);
  assert.equal(isAllowedHost('127.0.0.1', baseConfig.allowedHosts), false);
});

test('resolveUpstreamTarget routes root and prefixed subdomain requests safely', () => {
  const proxyOrigin = 'http://localhost:3000';

  const rootRes = resolveUpstreamTarget('/chat/agent?x=1', proxyOrigin, baseConfig);
  assert.equal(rootRes.ok, true);
  if (rootRes.ok) {
    assert.equal(rootRes.upstreamUrl, 'https://venice.ai/chat/agent?x=1');
    assert.equal(rootRes.isPrefixedProxy, false);
  }

  const clerkRes = resolveUpstreamTarget(
    '/__proxy/clerk.venice.ai/v1/client?redirect_url=http%3A%2F%2Flocalhost%3A3000%2Fsso-callback',
    proxyOrigin,
    baseConfig
  );
  assert.equal(clerkRes.ok, true);
  if (clerkRes.ok) {
    assert.equal(
      clerkRes.upstreamUrl,
      'https://clerk.venice.ai/v1/client?redirect_url=https%3A%2F%2Fvenice.ai%2Fsso-callback'
    );
    assert.equal(clerkRes.isPrefixedProxy, true);
  }

  const blockedRes = resolveUpstreamTarget(
    '/__proxy/169.254.169.254/latest/meta-data',
    proxyOrigin,
    baseConfig
  );
  assert.equal(blockedRes.ok, false);
  if (!blockedRes.ok) {
    assert.equal(blockedRes.status, 403);
  }
});

test('rewriteTextUrls maps target and allowed subdomains without touching third-party URLs', () => {
  const proxyOrigin = 'https://proxy.example.com';
  const input = JSON.stringify({
    home_url: 'https://venice.ai',
    sign_in_url: 'https://venice.ai/sign-in',
    clerk: 'https://clerk.venice.ai/v1/client',
    outerface: 'https://outerface.venice.ai/api/app/models',
    other: 'https://www.w3.org/2000/svg',
  });

  const rewritten = rewriteTextUrls(input, proxyOrigin, baseConfig, false);
  const parsed = JSON.parse(rewritten);
  assert.equal(parsed.home_url, 'https://proxy.example.com');
  assert.equal(parsed.sign_in_url, 'https://proxy.example.com/sign-in');
  assert.equal(
    parsed.clerk,
    'https://proxy.example.com/__proxy/clerk.venice.ai/v1/client'
  );
  assert.equal(
    parsed.outerface,
    'https://proxy.example.com/__proxy/outerface.venice.ai/api/app/models'
  );
  assert.equal(parsed.other, 'https://www.w3.org/2000/svg');
});

test('rewriteSetCookieHeader strips Domain and adapts SameSite/Secure cleanly', () => {
  const raw =
    '__client_uat=12345; Path=/; Domain=venice.ai; Max-Age=315360000; Secure; SameSite=Lax';

  const httpsCookie = rewriteSetCookieHeader(raw, true, false, true);
  assert.equal(httpsCookie.includes('Domain='), false);
  assert.equal(httpsCookie.includes('SameSite=None'), true);
  assert.equal(httpsCookie.includes('Secure'), true);

  const plainHttpCookie = rewriteSetCookieHeader(
    '__cf_bm=abc; HttpOnly; SameSite=None; Secure; Path=/; Domain=clerk.venice.ai',
    false,
    false,
    true
  );
  assert.equal(plainHttpCookie.includes('Domain='), false);
  assert.equal(plainHttpCookie.includes('Secure'), false);
  assert.equal(plainHttpCookie.includes('SameSite=Lax'), true);
});

test('rewriteLocationHeader and sanitizeContentSecurityPolicy preserve navigation and framing', () => {
  const proxyOrigin = 'http://localhost:3000';
  assert.equal(
    rewriteLocationHeader(
      'https://venice.ai/chat/agent',
      proxyOrigin,
      'https://venice.ai',
      baseConfig
    ),
    'http://localhost:3000/chat/agent'
  );
  assert.equal(
    rewriteLocationHeader(
      '/user',
      proxyOrigin,
      'https://accounts.venice.ai',
      baseConfig
    ),
    'http://localhost:3000/__proxy/accounts.venice.ai/user'
  );

  const csp =
    "frame-ancestors 'self' https://warpcast.com; connect-src https://outerface.venice.ai";
  const cleanCsp = sanitizeContentSecurityPolicy(csp, proxyOrigin, baseConfig);
  assert.equal(cleanCsp.includes('frame-ancestors'), false);
  assert.equal(
    cleanCsp.includes('http://localhost:3000/__proxy/outerface.venice.ai'),
    true
  );
});

test('rewriteRequestBodyRedirectUrls translates form and JSON redirect URLs back to target', () => {
  const proxyOrigin = 'http://localhost:3000';
  const formBody =
    'identifier=user%40example.com&redirect_url=http%3A%2F%2Flocalhost%3A3000%2Fsso-callback';
  const rewritten = rewriteRequestBodyRedirectUrls(
    formBody,
    'application/x-www-form-urlencoded',
    proxyOrigin,
    baseConfig
  );
  assert.equal(
    rewritten,
    'identifier=user%40example.com&redirect_url=https%3A%2F%2Fvenice.ai%2Fsso-callback'
  );
});

test('injectIntoHtml injects early interceptor right after <head> and strips integrity', () => {
  const proxyOrigin = 'http://localhost:3000';
  const html =
    '<!doctype html><html><head><script src="https://clerk.venice.ai/a.js" integrity="sha384-abc"></script></head><body></body></html>';
  const rewritten = rewriteTextUrls(html, proxyOrigin, baseConfig, true);
  const injected = injectIntoHtml(
    rewritten,
    buildClientInterceptorScript(proxyOrigin, baseConfig)
  );
  assert.equal(injected.includes('integrity='), false);
  assert.equal(injected.includes('data-proxy-interceptor="1"'), true);
  assert.ok(
    injected.indexOf('data-proxy-interceptor="1"') <
      injected.indexOf('src="http://localhost:3000/__proxy/clerk.venice.ai/a.js"')
  );
});

test('getProxyOrigin uses forwarded proto and host safely', () => {
  assert.equal(
    getProxyOrigin({
      headers: {
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'ais-dev.run.app',
      },
    }),
    'https://ais-dev.run.app'
  );
});

test('rewriteFlightStream and HTML __next_f rewriting recalculate T-frame hex byte lengths', () => {
  const proxyOrigin = 'http://localhost:3000';
  const payload = '{"url":"https://venice.ai/chat"}';
  const origHex = Buffer.byteLength(payload, 'utf8').toString(16);
  const flight = `1:I["https://venice.ai"]\n20:T${origHex},${payload}\n21:"ok"`;

  const rewrittenFlight = rewriteTextUrls(flight, proxyOrigin, baseConfig, false, true);
  const expectedPayload = '{"url":"http://localhost:3000/chat"}';
  const expectedHex = Buffer.byteLength(expectedPayload, 'utf8').toString(16);
  assert.equal(rewrittenFlight.includes(`20:T${expectedHex},${expectedPayload}`), true);

  const html = `<html><head></head><body><script>self.__next_f.push([1,${JSON.stringify(flight)}])</script></body></html>`;
  const rewrittenHtml = rewriteTextUrls(html, proxyOrigin, baseConfig, true, false);
  const match = rewrittenHtml.match(/self\.__next_f\.push\(\[1,(".*")\]\)/);
  assert.ok(match);
  const decodedAfter = JSON.parse(match[1]) as string;
  assert.equal(decodedAfter.includes(`20:T${expectedHex},${expectedPayload}`), true);
  assert.equal(rewriteFlightStream('', (s) => s), '');
});

test('normalizeProxyConfig normalizes apiUserAgentHosts and client interceptor preserves Request headers across fetch wrappers', () => {
  const cfg = normalizeProxyConfig({
    target: 'https://venice.ai',
    headers: {
      apiUserAgent: 'VeniceRelay/1.0',
      apiUserAgentHosts: ['OUTERFACE.VENICE.AI', 'api.venice.ai'],
    },
  });
  assert.equal(cfg.headers.apiUserAgent, 'VeniceRelay/1.0');
  assert.deepEqual(cfg.headers.apiUserAgentHosts, [
    'outerface.venice.ai',
    'api.venice.ai',
  ]);

  const script = buildClientInterceptorScript('http://localhost:3000', cfg);
  assert.equal(script.includes('var OrigHeaders=window.Headers;'), true);
  assert.equal(script.includes('mergeRequestAndInitHeaders(input.headers,init.headers)'), true);
});

