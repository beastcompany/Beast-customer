(function () {
  'use strict';

  const API_BASE = '/api';

  async function request(endpoint, options = {}) {
    const path = String(endpoint).replace(/^\/+/, '');
    const url = new URL(API_BASE + '/' + path, window.location.origin);

    if (url.origin !== window.location.origin ||
        !url.pathname.startsWith(API_BASE + '/')) {
      throw new Error('Invalid BEAST API endpoint');
    }

    const headers = new Headers(options.headers || {});
    headers.set('Accept', 'application/json');

    let body = options.body;

    if (body && typeof body !== 'string' &&
        !(body instanceof FormData)) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }

    const response = await fetch(url, {
      ...options,
      headers,
      body,
      credentials: 'same-origin'
    });

    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(result.message || 'BEAST API request failed');
    }

    return result;
  }

  window.BEAST_API = Object.freeze({
    baseUrl: API_BASE,
    request,
    health: () => request('health')
  });

  console.info('BEAST API client loaded');
})();
