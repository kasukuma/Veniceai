import assert from 'node:assert/strict';
import test from 'node:test';
import { handleRequest } from './worker.ts';

const originalFetch = globalThis.fetch;

test('Worker rejects secondary hosts not in the proxy allowlist', async () => {
  let fetchCalled = false;
  globalThis.fetch = (async () => {
    fetchCalled = true;
    return new Response('unexpected');
  }) as typeof fetch;

  try {
    const response = await handleRequest(
      new Request('https://proxy.example.com/__proxy/evil.example.com/')
    );
    assert.equal(response.status, 403);
    assert.equal(fetchCalled, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Worker rewrites upstream HTML, response headers, and request origin', async () => {
  let requestedUrl = '';
  let forwardedOrigin: string | null = null;
  globalThis.fetch = (async (input, init) => {
    requestedUrl = String(input);
    forwardedOrigin = new Headers(init?.headers).get('origin');
    return new Response(
      '<html><head></head><body><a href="https://venice.ai/chat">Chat</a></body></html>',
      {
        headers: {
          'content-type': 'text/html',
          'content-security-policy': "frame-ancestors 'self'; connect-src https://venice.ai",
          location: 'https://venice.ai/chat',
          'x-frame-options': 'DENY',
        },
      }
    );
  }) as typeof fetch;

  try {
    const response = await handleRequest(
      new Request('https://proxy.example.com/chat', {
        headers: { origin: 'https://proxy.example.com' },
      })
    );
    const html = await response.text();
    assert.equal(requestedUrl, 'https://venice.ai/chat');
    assert.equal(forwardedOrigin, 'https://venice.ai');
    assert.equal(response.headers.get('location'), 'https://proxy.example.com/chat');
    assert.equal(response.headers.has('x-frame-options'), false);
    assert.match(response.headers.get('content-security-policy') || '', /proxy\.example\.com/);
    assert.match(html, /data-proxy-interceptor="1"/);
    assert.match(html, /https:\/\/proxy\.example\.com\/chat/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Worker rewrites form redirect URLs before forwarding the request', async () => {
  let forwardedBody = '';
  globalThis.fetch = (async (_input, init) => {
    forwardedBody = String(init?.body);
    return new Response('ok');
  }) as typeof fetch;

  try {
    const response = await handleRequest(
      new Request('https://proxy.example.com/sign-in', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'redirect_url=https%3A%2F%2Fproxy.example.com%2Fcallback',
      })
    );
    assert.equal(response.status, 200);
    assert.equal(
      forwardedBody,
      'redirect_url=https%3A%2F%2Fvenice.ai%2Fcallback'
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Worker /ip validates and returns the outbound IP', async () => {
  globalThis.fetch = (async () => new Response('203.0.113.10\n')) as typeof fetch;
  try {
    const response = await handleRequest(new Request('https://proxy.example.com/ip'));
    assert.equal(response.status, 200);
    assert.equal(await response.text(), '203.0.113.10\n');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
