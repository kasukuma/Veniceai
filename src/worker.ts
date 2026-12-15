import rawProxyConfig from '../proxy.config.js';
import {
  buildClientInterceptorScript,
  injectIntoHtml,
  isLocalhostOrigin,
  isStreamingContentType,
  normalizeProxyConfig,
  resolveUpstreamTarget,
  rewriteLocationHeader,
  rewriteQueryOrTextRedirectUrls,
  rewriteRequestBodyRedirectUrls,
  rewriteSetCookieHeader,
  rewriteTextUrls,
  sanitizeContentSecurityPolicy,
  shouldRewriteBodyType,
} from './proxy/proxyUtils.ts';
import type { NormalizedProxyConfig } from './proxy/types.ts';

const config = normalizeProxyConfig(rawProxyConfig);

const STRIPPED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'proxy-connection',
  'content-length',
  'accept-encoding',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-for',
  'x-forwarded-port',
  'forwarded',
  'via',
  'x-real-ip',
]);

const STRIPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-encoding',
  'content-length',
]);

function isIpAddress(value: string): boolean {
  const octets = value.split('.');
  if (
    octets.length === 4 &&
    octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)
  ) {
    return true;
  }
  if (!value.includes(':')) return false;
  try {
    return new URL(`http://[${value}]/`).hostname.toLowerCase() === `[${value.toLowerCase()}]`;
  } catch {
    return false;
  }
}

function rewriteReferer(
  referer: string,
  proxyOrigin: string,
  proxyConfig: NormalizedProxyConfig
): string {
  try {
    const parsed = new URL(referer);
    const prefixSlash = `${proxyConfig.proxyPrefix}/`;
    if (parsed.pathname.startsWith(prefixSlash)) {
      const rest = parsed.pathname.slice(prefixSlash.length);
      const slashIndex = rest.indexOf('/');
      const host = slashIndex === -1 ? rest : rest.slice(0, slashIndex);
      const tail = slashIndex === -1 ? '/' : rest.slice(slashIndex) || '/';
      return `${proxyConfig.targetProtocol}//${host}${tail}${parsed.search}`;
    }
    if (parsed.origin === proxyOrigin) {
      return `${proxyConfig.targetOrigin}${parsed.pathname}${parsed.search}`;
    }
  } catch {
    // Rewrite URL-shaped values below.
  }
  return rewriteQueryOrTextRedirectUrls(referer, proxyOrigin, proxyConfig.targetOrigin);
}

function buildUpstreamHeaders(
  request: Request,
  proxyOrigin: string,
  upstreamHost: string,
  proxyConfig: NormalizedProxyConfig,
  isWebSocket: boolean
): Headers {
  const headers = new Headers();
  const useApiUserAgent = proxyConfig.headers.apiUserAgentHosts.includes(
    upstreamHost.toLowerCase()
  );

  request.headers.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (STRIPPED_REQUEST_HEADERS.has(name) && !(name === 'upgrade' && isWebSocket)) {
      return;
    }
    if (
      useApiUserAgent &&
      (name === 'user-agent' ||
        name === 'sec-ch-ua' ||
        name === 'sec-ch-ua-mobile' ||
        name === 'sec-ch-ua-platform')
    ) {
      return;
    }
    if (name === 'origin' && proxyConfig.auth.rewriteOrigin) {
      headers.set('origin', proxyConfig.targetOrigin);
      return;
    }
    if (name === 'referer' && proxyConfig.auth.rewriteOrigin) {
      headers.set('referer', rewriteReferer(value, proxyOrigin, proxyConfig));
      return;
    }
    headers.set(name, value);
  });

  headers.set('accept-encoding', 'gzip, deflate, br');
  if (useApiUserAgent) {
    headers.set('user-agent', proxyConfig.headers.apiUserAgent);
  } else if (!headers.has('user-agent')) {
    headers.set(
      'user-agent',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    );
  }
  return headers;
}

function applyCorsHeaders(request: Request, headers: Headers, proxyOrigin: string): void {
  headers.set('Access-Control-Allow-Origin', proxyOrigin);
  headers.set('Access-Control-Allow-Credentials', 'true');
  headers.set(
    'Access-Control-Allow-Headers',
    request.headers.get('access-control-request-headers') ||
      'Authorization, Content-Type, X-Requested-With'
  );
  headers.set(
    'Access-Control-Allow-Methods',
    'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD'
  );
  headers.set('Vary', 'Origin');
}

function copyResponseHeaders(
  upstream: Response,
  request: Request,
  proxyOrigin: string,
  upstreamOrigin: string,
  isPrefixedProxy: boolean,
  proxyConfig: NormalizedProxyConfig
): Headers {
  const headers = new Headers();
  upstream.headers.forEach((value, rawName) => {
    const name = rawName.toLowerCase();
    if (STRIPPED_RESPONSE_HEADERS.has(name) || name === 'set-cookie') return;
    if (name === 'x-frame-options' && proxyConfig.headers.stripFrameAncestors) return;
    if (name === 'strict-transport-security' && proxyConfig.headers.stripHsts) return;
    if (
      proxyConfig.headers.stripCrossOriginPolicies &&
      (name === 'cross-origin-opener-policy' ||
        name === 'cross-origin-embedder-policy' ||
        name === 'cross-origin-resource-policy')
    ) {
      return;
    }
    if (name === 'location') {
      headers.set(
        name,
        rewriteLocationHeader(value, proxyOrigin, upstreamOrigin, proxyConfig)
      );
      return;
    }
    if (name === 'content-security-policy' || name === 'content-security-policy-report-only') {
      const sanitized = sanitizeContentSecurityPolicy(value, proxyOrigin, proxyConfig);
      if (sanitized) headers.set(name, sanitized);
      return;
    }
    if (
      name === 'access-control-allow-origin' &&
      proxyConfig.headers.enableCorsForProxiedSubdomains &&
      value !== '*'
    ) {
      headers.set('access-control-allow-origin', proxyOrigin);
      headers.set('access-control-allow-credentials', 'true');
      return;
    }
    headers.set(name, value);
  });

  const getSetCookie = (upstream.headers as Headers & {
    getSetCookie?: () => string[];
  }).getSetCookie;
  const cookies =
    getSetCookie?.call(upstream.headers) ??
    (upstream.headers.get('set-cookie')
      ? [upstream.headers.get('set-cookie') as string]
      : []);
  for (const cookie of cookies) {
    headers.append(
      'Set-Cookie',
      proxyConfig.auth.rewriteCookies
        ? rewriteSetCookieHeader(
            cookie,
            proxyOrigin.startsWith('https://'),
            isLocalhostOrigin(proxyOrigin),
            proxyConfig.auth.iframeCookieFix
          )
        : cookie
    );
  }

  if (
    proxyConfig.headers.enableCorsForProxiedSubdomains &&
    isPrefixedProxy &&
    !headers.has('access-control-allow-origin')
  ) {
    applyCorsHeaders(request, headers, proxyOrigin);
  }
  return headers;
}

async function handleIpRequest(request: Request): Promise<Response> {
  try {
    const response = await fetch('https://api.ipify.org', {
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new Error(`IP lookup failed with status ${response.status}`);
    }
    const ip = (await response.text()).trim();
    if (!isIpAddress(ip)) {
      throw new Error('IP lookup returned an invalid address');
    }
    return new Response(request.method === 'HEAD' ? null : `${ip}\n`, {
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  } catch (error) {
    console.error(
      'Failed to look up worker egress IP:',
      error instanceof Error ? error.message : String(error)
    );
    return new Response('Failed to look up worker egress IP', {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }
}

export async function handleRequest(
  request: Request,
  proxyConfig: NormalizedProxyConfig = config
): Promise<Response> {
  const requestUrl = new URL(request.url);
  if (
    requestUrl.pathname === '/ip' &&
    (request.method === 'GET' || request.method === 'HEAD')
  ) {
    return handleIpRequest(request);
  }

  const proxyOrigin = requestUrl.origin;
  const resolution = resolveUpstreamTarget(
    `${requestUrl.pathname}${requestUrl.search}`,
    proxyOrigin,
    proxyConfig
  );
  if (!resolution.ok) {
    return new Response(resolution.error, {
      status: resolution.status,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }

  const isWebSocket = request.headers.get('upgrade')?.toLowerCase() === 'websocket';
  if (isWebSocket && !proxyConfig.websocket) {
    return new Response('WebSocket proxying is disabled', {
      status: 403,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }

  try {
    const headers = buildUpstreamHeaders(
      request,
      proxyOrigin,
      resolution.upstreamHost,
      proxyConfig,
      isWebSocket
    );
    let body: BodyInit | null | undefined;
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      body = request.body;
      const contentType = request.headers.get('content-type') || '';
      if (
        body &&
        proxyConfig.auth.rewriteRedirectUrls &&
        /application\/x-www-form-urlencoded|application\/json|text\/plain/i.test(
          contentType
        )
      ) {
        const bodyText = await request.clone().text();
        body = rewriteRequestBodyRedirectUrls(
          bodyText,
          contentType,
          proxyOrigin,
          proxyConfig
        );
      }
    }

    const upstream = await fetch(resolution.upstreamUrl, {
      method: request.method,
      headers,
      body,
      redirect: 'manual',
      signal: AbortSignal.any([
        AbortSignal.timeout(proxyConfig.timeoutMs),
        request.signal,
      ]),
    });

    if (isWebSocket && upstream.status === 101) {
      return upstream;
    }
    if (
      request.method === 'OPTIONS' &&
      upstream.status >= 400 &&
      proxyConfig.headers.enableCorsForProxiedSubdomains
    ) {
      const corsHeaders = new Headers();
      applyCorsHeaders(request, corsHeaders, proxyOrigin);
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const responseHeaders = copyResponseHeaders(
      upstream,
      request,
      proxyOrigin,
      resolution.upstreamOrigin,
      resolution.isPrefixedProxy,
      proxyConfig
    );

    if (
      !upstream.body ||
      request.method === 'HEAD' ||
      upstream.status === 204 ||
      upstream.status === 304
    ) {
      return new Response(null, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: responseHeaders,
      });
    }

    const contentType = upstream.headers.get('content-type') || '';
    if (isStreamingContentType(contentType)) {
      return new Response(upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: responseHeaders,
      });
    }

    const rewrite = shouldRewriteBodyType(contentType, proxyConfig);
    if (!rewrite.rewrite) {
      return new Response(upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: responseHeaders,
      });
    }

    let transformed = rewriteTextUrls(
      await upstream.text(),
      proxyOrigin,
      proxyConfig,
      rewrite.isHtml,
      rewrite.isFlightComponent
    );
    if (rewrite.isHtml && proxyConfig.injectClientInterceptor) {
      transformed = injectIntoHtml(
        transformed,
        buildClientInterceptorScript(proxyOrigin, proxyConfig)
      );
    }
    return new Response(transformed, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: responseHeaders,
    });
  } catch (error) {
    const timedOut =
      error instanceof Error &&
      (error.name === 'TimeoutError' || error.name === 'AbortError');
    console.error(
      `[worker-proxy] ${request.method} ${resolution.upstreamHost} error:`,
      error instanceof Error ? error.message : String(error)
    );
    return new Response(
      timedOut ? 'Upstream gateway timeout' : 'Bad Gateway: failed to reach upstream target',
      {
        status: timedOut ? 504 : 502,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      }
    );
  }
}

export default {
  fetch(request: Request): Promise<Response> {
    return handleRequest(request);
  },
};
