import net from 'node:net';
import tls from 'node:tls';
import { Readable } from 'node:stream';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import type { IncomingMessage, Server } from 'node:http';
import type { Duplex } from 'node:stream';
import type { Request, Response } from 'express';
import {
  buildClientInterceptorScript,
  getProxyOrigin,
  injectIntoHtml,
  isLocalhostOrigin,
  isStreamingContentType,
  resolveUpstreamTarget,
  rewriteLocationHeader,
  rewriteQueryOrTextRedirectUrls,
  rewriteRequestBodyRedirectUrls,
  rewriteSetCookieHeader,
  rewriteTextUrls,
  sanitizeContentSecurityPolicy,
  shouldRewriteBodyType,
} from './proxyUtils.ts';
import type { NormalizedProxyConfig } from './types.ts';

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

function readRawRequestBody(req: Request): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer | string) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function buildUpstreamHeaders(
  req: IncomingMessage,
  proxyOrigin: string,
  upstreamHost: string,
  config: NormalizedProxyConfig
): Headers {
  const headers = new Headers();
  const useApiUserAgent = config.headers.apiUserAgentHosts.includes(
    upstreamHost.toLowerCase()
  );

  for (const [rawKey, rawVal] of Object.entries(req.headers)) {
    if (!rawVal) continue;
    const key = rawKey.toLowerCase();
    if (STRIPPED_REQUEST_HEADERS.has(key)) continue;

    if (
      useApiUserAgent &&
      (key === 'user-agent' ||
        key === 'sec-ch-ua' ||
        key === 'sec-ch-ua-mobile' ||
        key === 'sec-ch-ua-platform')
    ) {
      continue;
    }

    if (key === 'origin' && config.auth.rewriteOrigin) {
      headers.set('origin', config.targetOrigin);
      continue;
    }

    if (key === 'referer' && config.auth.rewriteOrigin) {
      const refStr = Array.isArray(rawVal) ? rawVal[0] : rawVal;
      headers.set('referer', rewriteRefererHeader(refStr, proxyOrigin, config));
      continue;
    }

    if (Array.isArray(rawVal)) {
      headers.set(key, rawVal.join(', '));
    } else {
      headers.set(key, rawVal);
    }
  }

  headers.set('accept-encoding', 'gzip, deflate, br');
  if (useApiUserAgent) {
    headers.set('user-agent', config.headers.apiUserAgent);
  } else if (!headers.has('user-agent')) {
    headers.set(
      'user-agent',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    );
  }

  return headers;
}

function rewriteRefererHeader(
  referer: string,
  proxyOrigin: string,
  config: NormalizedProxyConfig
): string {
  try {
    const parsed = new URL(referer);
    const prefixSlash = `${config.proxyPrefix}/`;
    if (parsed.pathname.startsWith(prefixSlash)) {
      const rest = parsed.pathname.slice(prefixSlash.length);
      const idx = rest.indexOf('/');
      const host = idx === -1 ? rest : rest.slice(0, idx);
      const tail = idx === -1 ? '/' : rest.slice(idx) || '/';
      return `${config.targetProtocol}//${host}${tail}${parsed.search}`;
    }
    if (`${parsed.protocol}//${parsed.host}` === proxyOrigin) {
      return `${config.targetOrigin}${parsed.pathname}${parsed.search}`;
    }
  } catch {
    // Fallback below
  }
  return rewriteQueryOrTextRedirectUrls(referer, proxyOrigin, config.targetOrigin);
}

function applyCorsHeaders(
  req: Request,
  res: Response,
  proxyOrigin: string
): void {
  res.setHeader('Access-Control-Allow-Origin', proxyOrigin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  const reqHeaders = req.headers['access-control-request-headers'];
  if (typeof reqHeaders === 'string' && reqHeaders.trim()) {
    res.setHeader('Access-Control-Allow-Headers', reqHeaders);
  } else {
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Authorization, Content-Type, X-Requested-With'
    );
  }
  res.setHeader(
    'Access-Control-Allow-Methods',
    'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD'
  );
  res.setHeader('Vary', 'Origin');
}

export function createProxyHandler(getConfig: () => NormalizedProxyConfig) {
  return async (req: Request, res: Response): Promise<void> => {
    const config = getConfig();
    const proxyOrigin = getProxyOrigin(req);
    const resolution = resolveUpstreamTarget(req.originalUrl, proxyOrigin, config);

    if (!resolution.ok) {
      res.status(resolution.status).type('text/plain').send(resolution.error);
      return;
    }

    const abortController = new AbortController();
    const timeoutId = setTimeout(() => abortController.abort(), config.timeoutMs);
    res.on('close', () => {
      if (!res.writableFinished) {
        abortController.abort();
      }
    });

    try {
      const method = req.method.toUpperCase();
      const upstreamHeaders = buildUpstreamHeaders(
        req,
        proxyOrigin,
        resolution.upstreamHost,
        config
      );

      let bodyBuffer: Buffer | undefined;
      if (method !== 'GET' && method !== 'HEAD') {
        const rawBody = await readRawRequestBody(req);
        if (rawBody.length > 0) {
          const reqContentType = String(req.headers['content-type'] ?? '');
          if (
            config.auth.rewriteRedirectUrls &&
            (reqContentType.includes('application/x-www-form-urlencoded') ||
              reqContentType.includes('application/json') ||
              reqContentType.includes('text/plain'))
          ) {
            const rewritten = rewriteRequestBodyRedirectUrls(
              rawBody.toString('utf8'),
              reqContentType,
              proxyOrigin,
              config
            );
            bodyBuffer = Buffer.from(rewritten, 'utf8');
          } else {
            bodyBuffer = rawBody;
          }
        }
      }

      const upstreamRes = await fetch(resolution.upstreamUrl, {
        method,
        headers: upstreamHeaders,
        body: bodyBuffer ? new Uint8Array(bodyBuffer) : undefined,
        redirect: 'manual',
        signal: abortController.signal,
      });

      if (
        method === 'OPTIONS' &&
        upstreamRes.status >= 400 &&
        config.headers.enableCorsForProxiedSubdomains
      ) {
        applyCorsHeaders(req, res, proxyOrigin);
        res.status(204).end();
        return;
      }

      res.status(upstreamRes.status);

      const isHttpsClient = proxyOrigin.startsWith('https://');
      const isLocalhost = isLocalhostOrigin(proxyOrigin);

      // Copy & transform response headers
      upstreamRes.headers.forEach((value, rawName) => {
        const name = rawName.toLowerCase();
        if (STRIPPED_RESPONSE_HEADERS.has(name)) return;
        if (name === 'set-cookie') return; // Handled via getSetCookie() below

        if (name === 'x-frame-options' && config.headers.stripFrameAncestors) {
          return;
        }
        if (name === 'strict-transport-security' && config.headers.stripHsts) {
          return;
        }
        if (
          config.headers.stripCrossOriginPolicies &&
          (name === 'cross-origin-opener-policy' ||
            name === 'cross-origin-embedder-policy' ||
            name === 'cross-origin-resource-policy')
        ) {
          return;
        }

        if (name === 'location') {
          res.setHeader(
            'location',
            rewriteLocationHeader(value, proxyOrigin, resolution.upstreamOrigin, config)
          );
          return;
        }

        if (
          name === 'content-security-policy' ||
          name === 'content-security-policy-report-only'
        ) {
          const sanitized = sanitizeContentSecurityPolicy(value, proxyOrigin, config);
          if (sanitized) {
            res.setHeader(name, sanitized);
          }
          return;
        }

        if (
          name === 'access-control-allow-origin' &&
          config.headers.enableCorsForProxiedSubdomains &&
          value !== '*'
        ) {
          res.setHeader('access-control-allow-origin', proxyOrigin);
          res.setHeader('access-control-allow-credentials', 'true');
          return;
        }

        res.setHeader(name, value);
      });

      if (
        config.headers.enableCorsForProxiedSubdomains &&
        resolution.isPrefixedProxy &&
        !res.hasHeader('access-control-allow-origin')
      ) {
        applyCorsHeaders(req, res, proxyOrigin);
      }

      // Forward & rewrite Set-Cookie headers cleanly
      const setCookies =
        typeof upstreamRes.headers.getSetCookie === 'function'
          ? upstreamRes.headers.getSetCookie()
          : [];
      for (const cookie of setCookies) {
        const finalCookie = config.auth.rewriteCookies
          ? rewriteSetCookieHeader(
              cookie,
              isHttpsClient,
              isLocalhost,
              config.auth.iframeCookieFix
            )
          : cookie;
        res.append('Set-Cookie', finalCookie);
      }

      if (!upstreamRes.body || method === 'HEAD' || upstreamRes.status === 204 || upstreamRes.status === 304) {
        res.end();
        return;
      }

      const contentType = upstreamRes.headers.get('content-type') || '';

      if (isStreamingContentType(contentType)) {
        res.flushHeaders();
        const nodeStream = Readable.fromWeb(
          upstreamRes.body as unknown as WebReadableStream<Uint8Array>
        );
        nodeStream.on('error', () => {
          if (!res.writableEnded) res.end();
        });
        nodeStream.pipe(res);
        return;
      }

      const { rewrite, isHtml, isFlightComponent } = shouldRewriteBodyType(
        contentType,
        config
      );
      if (rewrite) {
        const text = await upstreamRes.text();
        let transformed = rewriteTextUrls(
          text,
          proxyOrigin,
          config,
          isHtml,
          isFlightComponent
        );
        if (isHtml && config.injectClientInterceptor) {
          transformed = injectIntoHtml(
            transformed,
            buildClientInterceptorScript(proxyOrigin, config)
          );
        }
        const buf = Buffer.from(transformed, 'utf8');
        res.setHeader('content-length', String(buf.byteLength));
        res.send(buf);
        return;
      }

      // Stream binary assets & static JS chunks directly
      const nodeStream = Readable.fromWeb(
        upstreamRes.body as unknown as WebReadableStream<Uint8Array>
      );
      nodeStream.on('error', () => {
        if (!res.writableEnded) res.end();
      });
      nodeStream.pipe(res);
    } catch (err) {
      if (res.writableEnded || res.destroyed) {
        return;
      }
      const cause =
        err instanceof Error && 'cause' in err ? String((err as { cause?: unknown }).cause) : '';
      console.error(
        `[proxy] ${req.method} ${resolution.upstreamHost} error:`,
        err instanceof Error ? err.message : String(err),
        cause
      );
      if (!res.headersSent) {
        const message =
          err instanceof Error && err.name === 'TimeoutError'
            ? 'Upstream gateway timeout'
            : 'Bad Gateway: failed to reach upstream target';
        res.status(502).type('text/plain').send(message);
      } else if (!res.writableEnded) {
        res.end();
      }
    } finally {
      clearTimeout(timeoutId);
    }
  };
}

export function attachWebSocketProxy(
  server: Server,
  getConfig: () => NormalizedProxyConfig
): void {
  server.on('upgrade', (req: IncomingMessage, clientSocket: Duplex, head: Buffer) => {
    const config = getConfig();
    if (!config.websocket) {
      clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const proxyOrigin = getProxyOrigin(req);
    const resolution = resolveUpstreamTarget(req.url || '/', proxyOrigin, config);
    if (!resolution.ok) {
      clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const isTls = resolution.upstreamOrigin.startsWith('https://');
    const port = isTls ? 443 : 80;
    const upstreamSocket = isTls
      ? tls.connect({
          host: resolution.upstreamHost,
          port,
          servername: resolution.upstreamHost,
        })
      : net.connect({ host: resolution.upstreamHost, port });

    upstreamSocket.setTimeout(config.timeoutMs);

    upstreamSocket.on('connect', () => {
      const headerLines: string[] = [
        `GET ${resolution.upstreamPathAndQuery} HTTP/1.1`,
        `Host: ${resolution.upstreamHost}`,
      ];

      for (const [rawKey, rawVal] of Object.entries(req.headers)) {
        if (!rawVal) continue;
        const key = rawKey.toLowerCase();
        if (
          key === 'host' ||
          key === 'x-forwarded-host' ||
          key === 'x-forwarded-proto' ||
          key === 'x-forwarded-for' ||
          key === 'forwarded'
        ) {
          continue;
        }
        const val = Array.isArray(rawVal) ? rawVal.join(', ') : rawVal;
        if (key === 'origin' && config.auth.rewriteOrigin) {
          headerLines.push(`Origin: ${config.targetOrigin}`);
        } else {
          headerLines.push(`${rawKey}: ${val}`);
        }
      }

      headerLines.push('', '');
      upstreamSocket.write(headerLines.join('\r\n'));
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }

      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    const cleanup = () => {
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };

    upstreamSocket.on('error', () => {
      if (!clientSocket.destroyed) {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      }
      cleanup();
    });
    upstreamSocket.on('timeout', cleanup);
    clientSocket.on('error', cleanup);
  });
}
