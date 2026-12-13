import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { IncomingMessage } from 'node:http';
import type {
  NormalizedProxyConfig,
  RawProxyConfig,
  UpstreamResolution,
} from './types.ts';

const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }

  // IPv6 checks
  if (host.includes(':')) {
    if (
      host === '::' ||
      host === '::1' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80') ||
      host.startsWith('::ffff:127.') ||
      host.startsWith('::ffff:10.') ||
      host.startsWith('::ffff:192.168.') ||
      host.startsWith('::ffff:169.254.') ||
      host.startsWith('::ffff:0.')
    ) {
      return true;
    }
    if (host.startsWith('::ffff:172.')) {
      const rest = host.slice('::ffff:'.length);
      return isPrivateOrLoopbackHost(rest);
    }
    return true;
  }

  // IPv4 literal checks
  const ipv4Match = host.match(IPV4_RE);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return true; // Block all raw IP literals in allowedHosts/proxy targets
  }

  return false;
}

export function isValidHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  if (!normalized || normalized.length > 253) return false;
  return VALID_HOSTNAME_RE.test(normalized);
}

export function isAllowedHost(hostname: string, allowedHosts: string[]): boolean {
  const host = hostname.trim().toLowerCase();
  if (!isValidHostname(host) || isPrivateOrLoopbackHost(host)) {
    return false;
  }

  for (const rawPattern of allowedHosts) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern || pattern === '*') continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // e.g. ".client.protect.clerk.com"
      if (suffix.length > 2 && host.endsWith(suffix) && host.length > suffix.length) {
        return true;
      }
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

export function normalizeProxyConfig(raw: RawProxyConfig): NormalizedProxyConfig {
  if (!raw || typeof raw.target !== 'string' || !raw.target.trim()) {
    throw new Error('proxy.config.js must export a valid "target" URL string.');
  }

  const parsed = new URL(raw.target.trim());
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported target protocol "${parsed.protocol}". Only http: and https: are allowed.`);
  }

  const targetHost = parsed.hostname.toLowerCase();
  if (!isValidHostname(targetHost) || isPrivateOrLoopbackHost(targetHost)) {
    throw new Error(`Invalid or restricted target host "${targetHost}".`);
  }

  const rawPrefix = (raw.proxyPrefix ?? '/__proxy').trim();
  const proxyPrefix = '/' + rawPrefix.replace(/^\/+|\/+$/g, '');
  if (proxyPrefix === '/') {
    throw new Error('proxyPrefix cannot be "/"');
  }

  const allowedSet = new Set<string>([targetHost]);
  for (const h of raw.allowedHosts ?? []) {
    const cleaned = String(h).trim().toLowerCase();
    if (!cleaned || cleaned === '*') continue;
    if (cleaned.startsWith('*.')) {
      const suffixHost = cleaned.slice(2);
      if (isValidHostname(suffixHost) && !isPrivateOrLoopbackHost(suffixHost)) {
        allowedSet.add(cleaned);
      }
    } else if (isValidHostname(cleaned) && !isPrivateOrLoopbackHost(cleaned)) {
      allowedSet.add(cleaned);
    }
  }

  return {
    targetOrigin: `${parsed.protocol}//${parsed.host}`,
    targetHost,
    targetProtocol: parsed.protocol,
    allowedHosts: [...allowedSet],
    proxyPrefix,
    auth: {
      rewriteOrigin: raw.auth?.rewriteOrigin ?? true,
      rewriteCookies: raw.auth?.rewriteCookies ?? true,
      rewriteRedirectUrls: raw.auth?.rewriteRedirectUrls ?? true,
      iframeCookieFix: raw.auth?.iframeCookieFix ?? true,
    },
    headers: {
      stripFrameAncestors: raw.headers?.stripFrameAncestors ?? true,
      stripHsts: raw.headers?.stripHsts ?? true,
      stripCrossOriginPolicies: raw.headers?.stripCrossOriginPolicies ?? true,
      enableCorsForProxiedSubdomains: raw.headers?.enableCorsForProxiedSubdomains ?? true,
      apiUserAgent:
        typeof raw.headers?.apiUserAgent === 'string' && raw.headers.apiUserAgent.trim()
          ? raw.headers.apiUserAgent.trim()
          : 'VeniceRelay/1.0',
      apiUserAgentHosts: Array.isArray(raw.headers?.apiUserAgentHosts)
        ? raw.headers.apiUserAgentHosts
            .map((h) => String(h).trim().toLowerCase())
            .filter(Boolean)
        : [],
    },
    rewriteBodyUrls: raw.rewriteBodyUrls ?? true,
    rewriteJsBodyUrls: raw.rewriteJsBodyUrls ?? false,
    injectClientInterceptor: raw.injectClientInterceptor ?? true,
    websocket: raw.websocket ?? true,
    timeoutMs: Math.max(5000, Number(raw.timeoutMs ?? 120000) || 120000),
  };
}

export async function loadProxyConfig(configPath = path.resolve(process.cwd(), 'proxy.config.js')): Promise<NormalizedProxyConfig> {
  const fileUrl = pathToFileURL(configPath).href;
  const loaded = await import(`${fileUrl}?t=${Date.now()}`);
  const raw: RawProxyConfig = loaded.default ?? loaded;
  return normalizeProxyConfig(raw);
}

export function getProxyOrigin(req: Pick<IncomingMessage, 'headers'> & { protocol?: string }): string {
  const rawProto = firstHeaderValue(req.headers['x-forwarded-proto']) || req.protocol || 'http';
  const proto = rawProto.toLowerCase() === 'https' ? 'https' : 'http';

  const rawHost =
    firstHeaderValue(req.headers['x-forwarded-host']) ||
    firstHeaderValue(req.headers.host) ||
    'localhost:3000';

  const safeHost = /^[a-zA-Z0-9.:-]+$/.test(rawHost) ? rawHost : 'localhost:3000';
  return `${proto}://${safeHost}`;
}

export function isLocalhostOrigin(proxyOrigin: string): boolean {
  try {
    const u = new URL(proxyOrigin);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

export function firstHeaderValue(val: string | string[] | undefined): string {
  if (!val) return '';
  const str = Array.isArray(val) ? val[0] : val;
  return str.split(',')[0]?.trim() ?? '';
}

export function rewriteQueryOrTextRedirectUrls(
  input: string,
  fromOrigin: string,
  toOrigin: string
): string {
  if (!input || fromOrigin === toOrigin) return input;
  const escapedFrom = escapeRegExp(fromOrigin);
  const encodedFrom = encodeURIComponent(fromOrigin);
  const encodedTo = encodeURIComponent(toOrigin);

  let out = input.replace(new RegExp(escapedFrom, 'gi'), toOrigin);
  if (encodedFrom !== fromOrigin) {
    out = out.replace(new RegExp(escapeRegExp(encodedFrom), 'gi'), encodedTo);
  }
  return out;
}

export function resolveUpstreamTarget(
  rawReqUrl: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig
): UpstreamResolution {
  const urlPath = rawReqUrl || '/';
  const qIndex = urlPath.indexOf('?');
  const pathname = qIndex === -1 ? urlPath : urlPath.slice(0, qIndex);
  let search = qIndex === -1 ? '' : urlPath.slice(qIndex);

  if (config.auth.rewriteRedirectUrls && search) {
    search = rewriteQueryOrTextRedirectUrls(search, proxyOrigin, config.targetOrigin);
  }

  const prefixSlash = `${config.proxyPrefix}/`;
  if (pathname.startsWith(prefixSlash)) {
    const afterPrefix = pathname.slice(prefixSlash.length);
    const slashIdx = afterPrefix.indexOf('/');
    const rawHost = slashIdx === -1 ? afterPrefix : afterPrefix.slice(0, slashIdx);
    const restPath = slashIdx === -1 ? '/' : afterPrefix.slice(slashIdx) || '/';

    let decodedHost = '';
    try {
      decodedHost = decodeURIComponent(rawHost).trim().toLowerCase();
    } catch {
      return { ok: false, status: 400, error: 'Malformed proxy host' };
    }

    if (!isAllowedHost(decodedHost, config.allowedHosts)) {
      return { ok: false, status: 403, error: `Host "${decodedHost}" is not allowed in proxy.config.js` };
    }

    const upstreamOrigin = `${config.targetProtocol}//${decodedHost}`;
    const upstreamPathAndQuery = `${restPath}${search}`;
    return {
      ok: true,
      upstreamOrigin,
      upstreamHost: decodedHost,
      upstreamPathAndQuery,
      upstreamUrl: `${upstreamOrigin}${upstreamPathAndQuery}`,
      isPrefixedProxy: true,
    };
  }

  const safePath = pathname.startsWith('/') ? pathname : `/${pathname}`;
  const upstreamPathAndQuery = `${safePath}${search}`;
  return {
    ok: true,
    upstreamOrigin: config.targetOrigin,
    upstreamHost: config.targetHost,
    upstreamPathAndQuery,
    upstreamUrl: `${config.targetOrigin}${upstreamPathAndQuery}`,
    isPrefixedProxy: false,
  };
}

export function mapUpstreamHostToProxyBase(
  host: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig,
  scheme: 'http' | 'ws' = 'http'
): string | null {
  const normalizedHost = host.toLowerCase();
  if (!isAllowedHost(normalizedHost, config.allowedHosts)) {
    return null;
  }

  let base = proxyOrigin;
  if (scheme === 'ws') {
    base = proxyOrigin.startsWith('https://')
      ? 'wss://' + proxyOrigin.slice('https://'.length)
      : 'ws://' + proxyOrigin.slice('http://'.length);
  }

  if (normalizedHost === config.targetHost) {
    return base;
  }
  return `${base}${config.proxyPrefix}/${normalizedHost}`;
}

export function rewritePlainTextUrls(
  text: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig
): string {
  if (!text) return text;

  let out = text;

  // 1. Standard URLs: https://host, http://host, wss://host, ws://host
  out = out.replace(
    /(https?:|wss?:)\/\/([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?/gi,
    (full, proto: string, host: string) => {
      const scheme = proto.toLowerCase().startsWith('ws') ? 'ws' : 'http';
      const mapped = mapUpstreamHostToProxyBase(host, proxyOrigin, config, scheme);
      return mapped ?? full;
    }
  );

  // 2. JSON-escaped URLs: https:\/\/host, wss:\/\/host
  const escapedProxyOrigin = proxyOrigin.replace(/\//g, '\\/');
  out = out.replace(
    /(https?:|wss?:)\\\/\\\/([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?/gi,
    (full, proto: string, host: string) => {
      const normalizedHost = host.toLowerCase();
      if (!isAllowedHost(normalizedHost, config.allowedHosts)) {
        return full;
      }
      const isWs = proto.toLowerCase().startsWith('ws');
      let base = escapedProxyOrigin;
      if (isWs) {
        base = proxyOrigin.startsWith('https://')
          ? 'wss:\\/\\/' + proxyOrigin.slice('https://'.length).replace(/\//g, '\\/')
          : 'ws:\\/\\/' + proxyOrigin.slice('http://'.length).replace(/\//g, '\\/');
      }
      if (normalizedHost === config.targetHost) {
        return base;
      }
      return `${base}${config.proxyPrefix.replace(/\//g, '\\/')}\\/${normalizedHost}`;
    }
  );

  // 3. URL-encoded target/allowed origins inside redirect parameters
  for (const host of config.allowedHosts) {
    if (host.startsWith('*.')) continue;
    const upstreamOrigin = `${config.targetProtocol}//${host}`;
    const mapped = mapUpstreamHostToProxyBase(host, proxyOrigin, config, 'http');
    if (mapped) {
      const encodedFrom = encodeURIComponent(upstreamOrigin);
      const encodedTo = encodeURIComponent(mapped);
      if (out.includes(encodedFrom)) {
        out = out.split(encodedFrom).join(encodedTo);
      }
    }
  }

  return out;
}

export function rewriteFlightStream(
  flightText: string,
  rewriteSegment: (segment: string) => string
): string {
  if (!flightText) return flightText;
  const buf = Buffer.from(flightText, 'utf8');
  const outParts: Buffer[] = [];
  let cursor = 0;

  while (cursor < buf.length) {
    const lineStart = cursor;
    let colonIdx = -1;
    const maxScan = Math.min(buf.length, lineStart + 20);
    for (let i = lineStart; i < maxScan; i++) {
      const b = buf[i];
      if (b === 0x3a) {
        colonIdx = i;
        break;
      }
      if (b === 0x0a) break;
    }

    if (
      colonIdx > lineStart &&
      colonIdx + 2 < buf.length &&
      buf[colonIdx + 1] === 0x54
    ) {
      const idStr = buf.subarray(lineStart, colonIdx).toString('ascii');
      if (/^[0-9a-f]+$/i.test(idStr)) {
        let commaIdx = -1;
        const maxLenScan = Math.min(buf.length, colonIdx + 16);
        for (let i = colonIdx + 2; i < maxLenScan; i++) {
          if (buf[i] === 0x2c) {
            commaIdx = i;
            break;
          }
          if (buf[i] === 0x0a) break;
        }
        if (commaIdx > colonIdx + 2) {
          const hexLenStr = buf.subarray(colonIdx + 2, commaIdx).toString('ascii');
          if (/^[0-9a-f]+$/i.test(hexLenStr)) {
            const byteLen = parseInt(hexLenStr, 16);
            const payloadStart = commaIdx + 1;
            const payloadEnd = payloadStart + byteLen;
            if (payloadEnd <= buf.length) {
              const payloadStr = buf
                .subarray(payloadStart, payloadEnd)
                .toString('utf8');
              const rewrittenPayload = rewriteSegment(payloadStr);
              const rewrittenBuf = Buffer.from(rewrittenPayload, 'utf8');
              const headerBuf = Buffer.from(
                `${idStr}:T${rewrittenBuf.byteLength.toString(16)},`,
                'utf8'
              );
              outParts.push(headerBuf, rewrittenBuf);
              cursor = payloadEnd;
              continue;
            }
          }
        }
      }
    }

    let nlIdx = buf.indexOf(0x0a, lineStart);
    if (nlIdx === -1) nlIdx = buf.length;
    else nlIdx = nlIdx + 1;
    const lineStr = buf.subarray(lineStart, nlIdx).toString('utf8');
    outParts.push(Buffer.from(rewriteSegment(lineStr), 'utf8'));
    cursor = nlIdx;
  }

  return Buffer.concat(outParts).toString('utf8');
}

function rewriteNextFlightInHtml(
  html: string,
  rewriteSegment: (segment: string) => string
): string {
  const marker = 'self.__next_f.push([1,"';
  if (!html.includes(marker)) {
    return rewriteSegment(html);
  }

  const parts: string[] = [];
  let cursor = 0;

  while (cursor < html.length) {
    const idx = html.indexOf(marker, cursor);
    if (idx === -1) {
      parts.push(rewriteSegment(html.slice(cursor)));
      break;
    }

    const strStart = idx + 'self.__next_f.push([1,'.length; // points at opening '"'
    let i = strStart + 1;
    let closed = false;
    while (i < html.length) {
      const ch = html.charCodeAt(i);
      if (ch === 0x5c /* '\\' */) {
        i += 2;
        continue;
      }
      if (ch === 0x22 /* '"' */) {
        closed = true;
        break;
      }
      i++;
    }

    if (!closed) {
      parts.push(rewriteSegment(html.slice(cursor)));
      break;
    }

    // Rewrite HTML before the string literal
    parts.push(rewriteSegment(html.slice(cursor, strStart)));

    const rawLiteral = html.slice(strStart, i + 1);
    try {
      const decoded = JSON.parse(rawLiteral) as string;
      const rewrittenFlight = rewriteFlightStream(decoded, rewriteSegment);
      const encoded = JSON.stringify(rewrittenFlight)
        .replace(/</g, '\\u003c')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
      parts.push(encoded);
    } catch {
      parts.push(rawLiteral);
    }

    cursor = i + 1;
  }

  return parts.join('');
}

export function rewriteTextUrls(
  text: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig,
  isHtml: boolean,
  isFlightComponent = false
): string {
  if (!text) return text;

  const rewriteSegment = (seg: string) =>
    rewritePlainTextUrls(seg, proxyOrigin, config);

  if (isFlightComponent) {
    return rewriteFlightStream(text, rewriteSegment);
  }

  if (isHtml) {
    let out = rewriteNextFlightInHtml(text, rewriteSegment);
    // Strip integrity attributes on <script> and <link> so rewritten assets never fail SRI
    out = out.replace(/\s+integrity=(?:"[^"]*"|'[^']*')/gi, '');
    if (config.headers.stripFrameAncestors) {
      out = out.replace(
        /<meta[^>]+http-equiv=["']?Content-Security-Policy["']?[^>]*>/gi,
        ''
      );
    }
    return out;
  }

  return rewriteSegment(text);
}

export function rewriteLocationHeader(
  location: string,
  proxyOrigin: string,
  currentUpstreamOrigin: string,
  config: NormalizedProxyConfig
): string {
  if (!location) return location;

  // Relative redirect (e.g. "/chat/agent") stays relative on proxy
  if (location.startsWith('/') && !location.startsWith('//')) {
    if (currentUpstreamOrigin !== config.targetOrigin) {
      try {
        const upstreamHost = new URL(currentUpstreamOrigin).hostname.toLowerCase();
        if (isAllowedHost(upstreamHost, config.allowedHosts)) {
          return `${proxyOrigin}${config.proxyPrefix}/${upstreamHost}${location}`;
        }
      } catch {
        // fallback below
      }
    }
    return location;
  }

  // Protocol-relative redirect (e.g. "//venice.ai/chat")
  const candidate = location.startsWith('//')
    ? `${config.targetProtocol}${location}`
    : location;

  try {
    const parsed = new URL(candidate);
    const mapped = mapUpstreamHostToProxyBase(parsed.hostname, proxyOrigin, config, 'http');
    if (mapped) {
      return `${mapped}${parsed.pathname}${parsed.search}${parsed.hash}`;
    }
  } catch {
    // Not a valid absolute URL, return as-is
  }

  return location;
}

export function rewriteSetCookieHeader(
  cookieStr: string,
  isHttpsClient: boolean,
  isLocalhost: boolean,
  iframeCookieFix: boolean
): string {
  const parts = cookieStr.split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return cookieStr;

  const nameValue = parts[0];
  const attrs: string[] = [];
  let hasSameSite = false;
  let hasSecure = false;
  let hasPartitioned = false;

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i];
    const eqIdx = attr.indexOf('=');
    const key = (eqIdx === -1 ? attr : attr.slice(0, eqIdx)).trim().toLowerCase();
    const val = eqIdx === -1 ? '' : attr.slice(eqIdx + 1).trim();

    if (key === 'domain') {
      // Strip upstream Domain so cookie binds to proxy host
      continue;
    }

    if (key === 'secure') {
      if (isHttpsClient || isLocalhost) {
        hasSecure = true;
      }
      continue;
    }

    if (key === 'samesite') {
      hasSameSite = true;
      if (isHttpsClient && iframeCookieFix && val.toLowerCase() === 'lax') {
        attrs.push('SameSite=None');
        hasSecure = true;
      } else if (!isHttpsClient && !isLocalhost && val.toLowerCase() === 'none') {
        attrs.push('SameSite=Lax');
      } else {
        attrs.push(`SameSite=${val || 'Lax'}`);
      }
      continue;
    }

    if (key === 'partitioned') {
      if (isHttpsClient || isLocalhost) {
        hasPartitioned = true;
      }
      continue;
    }

    attrs.push(attr);
  }

  if (isHttpsClient && iframeCookieFix && !hasSameSite) {
    attrs.push('SameSite=None');
    hasSecure = true;
  }

  if (hasSecure) {
    attrs.push('Secure');
  }
  if (hasPartitioned) {
    attrs.push('Partitioned');
  }

  return [nameValue, ...attrs].join('; ');
}

export function sanitizeContentSecurityPolicy(
  csp: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig
): string {
  const directives = csp
    .split(';')
    .map((d) => d.trim())
    .filter(Boolean);

  const kept: string[] = [];
  const isHttpProxy = proxyOrigin.startsWith('http://');
  for (const dir of directives) {
    const lower = dir.toLowerCase();
    if (config.headers.stripFrameAncestors && lower.startsWith('frame-ancestors')) {
      continue;
    }
    if (isHttpProxy && lower === 'upgrade-insecure-requests') {
      continue;
    }
    if (
      lower.startsWith('connect-src') ||
      lower.startsWith('script-src') ||
      lower.startsWith('style-src') ||
      lower.startsWith('img-src') ||
      lower.startsWith('font-src') ||
      lower.startsWith('frame-src') ||
      lower.startsWith('worker-src')
    ) {
      let updated = rewriteTextUrls(dir, proxyOrigin, config, false);
      if (!updated.includes("'self'")) {
        updated = updated.replace(/^([a-z-]+)\s+/, `$1 'self' `);
      }
      kept.push(updated);
      continue;
    }
    kept.push(dir);
  }
  return kept.join('; ');
}

export function shouldRewriteBodyType(
  contentType: string,
  config: NormalizedProxyConfig
): { rewrite: boolean; isHtml: boolean; isFlightComponent: boolean } {
  const ct = contentType.toLowerCase();
  if (!config.rewriteBodyUrls) {
    return { rewrite: false, isHtml: false, isFlightComponent: false };
  }
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) {
    return { rewrite: true, isHtml: true, isFlightComponent: false };
  }
  if (ct.includes('text/x-component')) {
    return { rewrite: true, isHtml: false, isFlightComponent: true };
  }
  if (
    ct.includes('application/json') ||
    ct.includes('text/css') ||
    ct.includes('application/manifest+json')
  ) {
    return { rewrite: true, isHtml: false, isFlightComponent: false };
  }
  if (
    config.rewriteJsBodyUrls &&
    (ct.includes('javascript') || ct.includes('ecmascript'))
  ) {
    return { rewrite: true, isHtml: false, isFlightComponent: false };
  }
  return { rewrite: false, isHtml: false, isFlightComponent: false };
}

export function isStreamingContentType(contentType: string): boolean {
  const ct = contentType.toLowerCase();
  return (
    ct.includes('text/event-stream') ||
    ct.includes('application/x-ndjson') ||
    ct.includes('application/grpc')
  );
}

export function rewriteRequestBodyRedirectUrls(
  bodyText: string,
  contentType: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig
): string {
  if (!bodyText || !config.auth.rewriteRedirectUrls) return bodyText;
  const ct = contentType.toLowerCase();
  if (
    ct.includes('application/x-www-form-urlencoded') ||
    ct.includes('application/json') ||
    ct.includes('text/plain')
  ) {
    return rewriteQueryOrTextRedirectUrls(bodyText, proxyOrigin, config.targetOrigin);
  }
  return bodyText;
}

export function buildClientInterceptorScript(
  proxyOrigin: string,
  config: NormalizedProxyConfig
): string {
  const payload = JSON.stringify({
    proxyOrigin,
    proxyPrefix: config.proxyPrefix,
    targetHost: config.targetHost,
    targetProtocol: config.targetProtocol,
    allowedHosts: config.allowedHosts,
  });

  // Self-contained early-execution hook installed at the very top of <head>
  return `<script data-proxy-interceptor="1">(function(){
var cfg=${payload};
if(window.__PROXY_INTERCEPTOR_ACTIVE__)return;
window.__PROXY_INTERCEPTOR_ACTIVE__=true;

function matchAllowed(host){
  if(!host)return false;
  var h=host.toLowerCase();
  for(var i=0;i<cfg.allowedHosts.length;i++){
    var p=cfg.allowedHosts[i];
    if(p.slice(0,2)==='*.'){
      var suf=p.slice(1);
      if(h.length>suf.length&&h.slice(-suf.length)===suf)return true;
    }else if(h===p){
      return true;
    }
  }
  return false;
}

function rewriteUrl(input,isWs){
  if(typeof input!=='string')return input;
  var s=input.trim();
  if(!s||s.indexOf('data:')===0||s.indexOf('blob:')===0||s.indexOf('javascript:')===0||s.indexOf('#')===0)return input;
  if(s.indexOf(cfg.proxyOrigin)===0)return input;
  if(s.indexOf('//')===0){
    s=(isWs?(cfg.proxyOrigin.indexOf('https:')===0?'wss:':'ws:'):cfg.targetProtocol)+s;
  }
  if(s.indexOf('http://')!==0&&s.indexOf('https://')!==0&&s.indexOf('ws://')!==0&&s.indexOf('wss://')!==0){
    return input;
  }
  try{
    var u=new URL(s);
    var host=u.hostname.toLowerCase();
    if(!matchAllowed(host))return input;
    var base=cfg.proxyOrigin;
    if(isWs||(u.protocol==='ws:'||u.protocol==='wss:')){
      base=(cfg.proxyOrigin.indexOf('https:')===0?'wss://':'ws://')+cfg.proxyOrigin.replace(/^https?:\\/\\//,'');
    }
    if(host===cfg.targetHost){
      return base+u.pathname+u.search+u.hash;
    }
    return base+cfg.proxyPrefix+'/'+host+u.pathname+u.search+u.hash;
  }catch(e){
    return input;
  }
}

// 1. Patch Request & fetch
var OrigHeaders=window.Headers;
if(window.Request){
  var OrigRequest=window.Request;
  var PatchedRequest=function(input,init){
    if(typeof input==='string'){
      input=rewriteUrl(input,false);
    }else if(input instanceof URL){
      input=rewriteUrl(input.href,false);
    }else if(input&&typeof input==='object'&&typeof input.url==='string'){
      var rwReq=rewriteUrl(input.url,false);
      if(rwReq!==input.url){
        var baseReq=new OrigRequest(rwReq,input);
        return init!==undefined?new OrigRequest(baseReq,init):baseReq;
      }
    }
    return init!==undefined?new OrigRequest(input,init):new OrigRequest(input);
  };
  PatchedRequest.prototype=OrigRequest.prototype;
  window.Request=PatchedRequest;
}

function mergeRequestAndInitHeaders(reqHeaders,initHeaders){
  var merged=new OrigHeaders();
  var copyInto=function(src){
    if(!src)return;
    if(typeof src.forEach==='function'){
      src.forEach(function(val,key){merged.set(key,val);});
      return;
    }
    if(Array.isArray(src)){
      for(var i=0;i<src.length;i++){
        if(Array.isArray(src[i])&&src[i].length>=2){
          merged.set(String(src[i][0]),String(src[i][1]));
        }
      }
      return;
    }
    if(typeof src==='object'){
      var keys=Object.keys(src);
      for(var j=0;j<keys.length;j++){
        var k=keys[j];
        if(src[k]!==undefined){
          merged.set(k,String(src[k]));
        }
      }
    }
  };
  copyInto(reqHeaders);
  copyInto(initHeaders);
  return merged;
}

var origFetch=window.fetch;
window.fetch=function(input,init){
  try{
    if(typeof input==='string'){
      input=rewriteUrl(input,false);
    }else if(input instanceof URL){
      input=rewriteUrl(input.href,false);
    }else if(input&&typeof input==='object'&&typeof input.url==='string'){
      if(init&&init.headers&&input.headers){
        init=Object.assign({},init,{headers:mergeRequestAndInitHeaders(input.headers,init.headers)});
      }
      var rw=rewriteUrl(input.url,false);
      if(rw!==input.url){
        if(input.body&&input.method!=='GET'&&input.method!=='HEAD'){
          var reqClone=input.clone();
          var selfCtx=this;
          return reqClone.arrayBuffer().then(function(buf){
            return origFetch.call(selfCtx,rw,{
              method:reqClone.method,
              headers:(init&&init.headers)?init.headers:reqClone.headers,
              body:buf,
              credentials:reqClone.credentials,
              mode:reqClone.mode,
              cache:reqClone.cache,
              redirect:reqClone.redirect,
              referrer:reqClone.referrer,
              signal:reqClone.signal
            });
          });
        }
        input=new Request(rw,input);
      }
    }
  }catch(e){}
  return origFetch.call(this,input,init);
};

// 2. Patch XMLHttpRequest
var origXhrOpen=XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open=function(method,url){
  try{
    if(typeof url==='string'){
      arguments[1]=rewriteUrl(url,false);
    }else if(url instanceof URL){
      arguments[1]=rewriteUrl(url.href,false);
    }
  }catch(e){}
  return origXhrOpen.apply(this,arguments);
};

// 3. Patch WebSocket
if(window.WebSocket){
  var OrigWS=window.WebSocket;
  var PatchedWS=function(url,protocols){
    var rw=typeof url==='string'?rewriteUrl(url,true):(url instanceof URL?rewriteUrl(url.href,true):url);
    return protocols!==undefined?new OrigWS(rw,protocols):new OrigWS(rw);
  };
  PatchedWS.prototype=OrigWS.prototype;
  PatchedWS.CONNECTING=OrigWS.CONNECTING;
  PatchedWS.OPEN=OrigWS.OPEN;
  PatchedWS.CLOSING=OrigWS.CLOSING;
  PatchedWS.CLOSED=OrigWS.CLOSED;
  window.WebSocket=PatchedWS;
}

// 4. Patch EventSource
if(window.EventSource){
  var OrigES=window.EventSource;
  var PatchedES=function(url,opts){
    var rw=typeof url==='string'?rewriteUrl(url,false):url;
    return new OrigES(rw,opts);
  };
  PatchedES.prototype=OrigES.prototype;
  window.EventSource=PatchedES;
}

// 5. Patch navigator.sendBeacon
if(navigator.sendBeacon){
  var origBeacon=navigator.sendBeacon.bind(navigator);
  navigator.sendBeacon=function(url,data){
    return origBeacon(typeof url==='string'?rewriteUrl(url,false):url,data);
  };
}

// 6. Patch window.open
var origOpen=window.open;
window.open=function(url,target,features){
  if(typeof url==='string'){
    url=rewriteUrl(url,false);
  }
  return origOpen.call(this,url,target,features);
};

// 7. Patch document.cookie so Clerk/auth cookies specifying Domain=.venice.ai bind to proxy host
try{
  var cookieDesc=Object.getOwnPropertyDescriptor(Document.prototype,'cookie')||
                 Object.getOwnPropertyDescriptor(HTMLDocument.prototype,'cookie');
  if(cookieDesc&&cookieDesc.configurable){
    Object.defineProperty(document,'cookie',{
      configurable:true,
      enumerable:true,
      get:function(){return cookieDesc.get.call(document);},
      set:function(val){
        if(typeof val==='string'){
          val=val.replace(/;\\s*domain=[^;]*/gi,'');
          if(location.protocol!=='https:'&&location.hostname!=='localhost'&&location.hostname!=='127.0.0.1'){
            val=val.replace(/;\\s*secure\\b/gi,'');
            val=val.replace(/;\\s*samesite=none\\b/gi,'; SameSite=Lax');
          }
        }
        return cookieDesc.set.call(document,val);
      }
    });
  }
}catch(e){}

// 8. Patch DOM element src/href setters & setAttribute for dynamic Clerk/Venice scripts & iframes
function patchProp(proto,prop){
  if(!proto)return;
  var desc=Object.getOwnPropertyDescriptor(proto,prop);
  if(!desc||!desc.set||!desc.configurable)return;
  Object.defineProperty(proto,prop,{
    configurable:true,
    enumerable:desc.enumerable,
    get:desc.get,
    set:function(v){
      return desc.set.call(this,typeof v==='string'?rewriteUrl(v,false):v);
    }
  });
}
patchProp(HTMLScriptElement.prototype,'src');
patchProp(HTMLIFrameElement.prototype,'src');
patchProp(HTMLImageElement.prototype,'src');
patchProp(HTMLLinkElement.prototype,'href');
patchProp(HTMLAnchorElement.prototype,'href');

var origSetAttr=Element.prototype.setAttribute;
Element.prototype.setAttribute=function(name,value){
  if(typeof name==='string'&&typeof value==='string'){
    var lower=name.toLowerCase();
    if(lower==='src'||lower==='href'){
      value=rewriteUrl(value,false);
    }else if(lower==='integrity'){
      return;
    }
  }
  return origSetAttr.call(this,name,value);
};
})();</script>`;
}

export function injectIntoHtml(html: string, scriptTag: string): string {
  if (!scriptTag) return html;
  const headMatch = html.match(/<head(?:\s[^>]*)?>/i);
  if (headMatch && headMatch.index !== undefined) {
    const insertAt = headMatch.index + headMatch[0].length;
    return html.slice(0, insertAt) + scriptTag + html.slice(insertAt);
  }
  const htmlMatch = html.match(/<html(?:\s[^>]*)?>/i);
  if (htmlMatch && htmlMatch.index !== undefined) {
    const insertAt = htmlMatch.index + htmlMatch[0].length;
    return html.slice(0, insertAt) + scriptTag + html.slice(insertAt);
  }
  return scriptTag + html;
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
