// BEAST MONEY TRANSFER — Phase 2 Cloudflare Pages First-Party /api/* Reverse Proxy
// Target path in repository: functions/api/[[path]].js
// Proxies same-origin requests from https://beast-customer.pages.dev/api/*
// to https://beast-money-transfer-f0iy.onrender.com/api/* while preserving
// HttpOnly session cookies, Origin headers, Idempotency-Key, and strict no-store caching.

const DEFAULT_BACKEND_ORIGIN = 'https://beast-money-transfer-f0iy.onrender.com';

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'cf-visitor',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto'
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

function resolveBackendOrigin(env) {
  const configured = String((env && env.BEAST_BACKEND_ORIGIN) || DEFAULT_BACKEND_ORIGIN).trim();
  const parsed = new URL(configured);
  if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
    throw new Error('BEAST_BACKEND_ORIGIN must use HTTPS.');
  }
  return parsed.origin;
}

export async function onRequest(context) {
  const { request, env } = context;
  const incomingUrl = new URL(request.url);

  if (incomingUrl.pathname !== '/api' && !incomingUrl.pathname.startsWith('/api/')) {
    return new Response(
      JSON.stringify({ success: false, message: 'Invalid API path.' }),
      {
        status: 404,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        }
      }
    );
  }

  const method = request.method.toUpperCase();
  const secFetchSite = String(request.headers.get('sec-fetch-site') || '').toLowerCase();
  if (
    method !== 'GET' &&
    method !== 'HEAD' &&
    method !== 'OPTIONS' &&
    secFetchSite === 'cross-site'
  ) {
    return new Response(
      JSON.stringify({ success: false, message: 'Cross-site requests are not permitted.' }),
      {
        status: 403,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        }
      }
    );
  }

  let backendOrigin;
  try {
    backendOrigin = resolveBackendOrigin(env);
  } catch {
    return new Response(
      JSON.stringify({ success: false, message: 'Proxy backend configuration error.' }),
      {
        status: 500,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        }
      }
    );
  }

  const targetUrl = new URL(incomingUrl.pathname + incomingUrl.search, backendOrigin);

  const forwardHeaders = new Headers();
  for (const [key, value] of request.headers.entries()) {
    if (!HOP_BY_HOP_REQUEST_HEADERS.has(key.toLowerCase())) {
      forwardHeaders.set(key, value);
    }
  }

  const idempotencyKey = request.headers.get('idempotency-key');
  if (idempotencyKey) {
    forwardHeaders.set('Idempotency-Key', idempotencyKey);
  }

  if (!forwardHeaders.has('origin') && !forwardHeaders.has('referer')) {
    forwardHeaders.set('origin', incomingUrl.origin);
  }

  const clientIp = request.headers.get('cf-connecting-ip');
  if (clientIp) {
    forwardHeaders.set('x-forwarded-for', clientIp);
  }
  forwardHeaders.set('x-forwarded-host', incomingUrl.host);
  forwardHeaders.set('x-forwarded-proto', incomingUrl.protocol.replace(':', ''));

  const hasBody = method !== 'GET' && method !== 'HEAD';

  let upstreamResponse;
  try {
    upstreamResponse = await fetch(targetUrl.toString(), {
      method,
      headers: forwardHeaders,
      body: hasBody ? request.body : undefined,
      redirect: 'manual'
    });
  } catch {
    return new Response(
      JSON.stringify({
        success: false,
        code: 'BACKEND_UNREACHABLE',
        message: 'Unable to reach BEAST backend service.'
      }),
      {
        status: 502,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store'
        }
      }
    );
  }

  const responseHeaders = new Headers();
  for (const [key, value] of upstreamResponse.headers.entries()) {
    const lower = key.toLowerCase();
    if (lower === 'set-cookie' || HOP_BY_HOP_RESPONSE_HEADERS.has(lower)) continue;
    responseHeaders.set(key, value);
  }

  const setCookies = typeof upstreamResponse.headers.getSetCookie === 'function'
    ? upstreamResponse.headers.getSetCookie()
    : (upstreamResponse.headers.get('set-cookie') ? [upstreamResponse.headers.get('set-cookie')] : []);

  for (const cookie of setCookies) {
    const cleaned = String(cookie).replace(/;\s*Domain=[^;]*/gi, '');
    responseHeaders.append('Set-Cookie', cleaned);
  }

  if (!responseHeaders.has('Cache-Control')) {
    responseHeaders.set('Cache-Control', 'no-store');
  }
  responseHeaders.set('Vary', 'Origin, Cookie');

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders
  });
}
