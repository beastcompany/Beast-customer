(function () {
  'use strict';

  const API_BASE = '/api';

  function makeIdempotencyKey(prefix) {
    const cleanPrefix = String(prefix || 'bst').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 16) || 'bst';
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return `${cleanPrefix}-${window.crypto.randomUUID()}`;
    }
    return `${cleanPrefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  }

  function qs(params) {
    if (!params) return '';
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
    }
    const str = sp.toString();
    return str ? `?${str}` : '';
  }

  async function request(endpoint, options = {}) {
    const path = String(endpoint || '').replace(/^\/+/, '');
    if (!path || path.includes('..')) {
      throw new Error('Invalid BEAST API endpoint');
    }

    const url = new URL(API_BASE + '/' + path, window.location.origin);
    if (url.origin !== window.location.origin || !url.pathname.startsWith(API_BASE + '/')) {
      throw new Error('Invalid BEAST API endpoint');
    }

    const headers = new Headers(options.headers || {});
    headers.set('Accept', options.accept || 'application/json');
    if (options.idempotencyKey) {
      headers.set('Idempotency-Key', String(options.idempotencyKey));
    }

    let body = options.body;
    if (body !== undefined && body !== null && typeof body !== 'string' && !(body instanceof FormData)) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }

    const response = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body,
      credentials: 'same-origin',
      cache: 'no-store'
    });

    if (options.rawText) {
      const text = await response.text();
      if (!response.ok) {
        let parsed = {};
        try { parsed = JSON.parse(text); } catch {}
        const err = new Error(parsed.message || 'BEAST API request failed');
        err.status = response.status;
        err.code = parsed.code || null;
        throw err;
      }
      return text;
    }

    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(result.message || 'BEAST API request failed');
      error.status = response.status;
      error.code = result.code || null;
      error.details = result;
      throw error;
    }

    return result;
  }

  const auth = Object.freeze({
    countries: () => request('auth/countries'),
    register: (payload) => request('auth/register', { method: 'POST', body: payload }),
    login: (payload) => request('auth/login', { method: 'POST', body: payload }),
    me: () => request('auth/me'),
    logout: () => request('auth/logout', { method: 'POST' }),
    verifyPin: (pin) => request('auth/verify-pin', { method: 'POST', body: { pin } }),
    changePin: (payload) => request('auth/change-pin', { method: 'POST', body: payload }),
    changePassword: (payload) => request('auth/change-password', { method: 'POST', body: payload })
  });

  const wallet = Object.freeze({
    overview: () => request('wallet/overview'),
    recipient: (q) => request(`wallet/recipient${qs({ q })}`),
    transfer: (payload, idempotencyKey) =>
      request('wallet/transfer', {
        method: 'POST',
        body: payload,
        idempotencyKey: idempotencyKey || makeIdempotencyKey('p2p')
      }),
    transactions: (params) => request(`wallet/transactions${qs(params)}`),
    transaction: (reference) => request(`wallet/transactions/${encodeURIComponent(reference)}`)
  });

  const adminAuth = Object.freeze({
    bootstrapStatus: () => request('admin/auth/bootstrap-status'),
    bootstrapStart: (payload) => request('admin/auth/bootstrap/start', { method: 'POST', body: payload }),
    bootstrapComplete: (payload) => request('admin/auth/bootstrap/complete', { method: 'POST', body: payload }),
    inviteInfo: (token) => request(`admin/auth/invites/${encodeURIComponent(token)}/info`),
    claimInvite: (payload) => request('admin/auth/invites/claim', { method: 'POST', body: payload }),
    loginPassphrase: (payload) => request('admin/auth/login/passphrase', { method: 'POST', body: payload }),
    loginTotp: (payload) => request('admin/auth/login/totp', { method: 'POST', body: payload }),
    loginOwnerKey: (payload) => request('admin/auth/login/owner-key', { method: 'POST', body: payload }),
    loginWebAuthnOptions: (loginTicket) =>
      request('admin/auth/login/webauthn-options', { method: 'POST', body: { loginTicket } }),
    loginWebAuthn: (payload) => request('admin/auth/login/webauthn', { method: 'POST', body: payload }),
    me: () => request('admin/auth/me'),
    stepUp: (payload) => request('admin/auth/step-up', { method: 'POST', body: payload }),
    logout: () => request('admin/auth/logout', { method: 'POST' }),
    sessions: () => request('admin/auth/sessions'),
    revokeSession: (id) => request(`admin/auth/sessions/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: {} }),
    changePassphrase: (payload) => request('admin/auth/change-passphrase', { method: 'POST', body: payload }),
    changeOwnerKey: (payload) => request('admin/auth/change-owner-key', { method: 'POST', body: payload }),
    webauthnRegisterOptions: () => request('admin/auth/webauthn/register/options', { method: 'POST', body: {} }),
    webauthnRegisterVerify: (payload) =>
      request('admin/auth/webauthn/register/verify', { method: 'POST', body: payload }),
    webauthnDelete: (id) => request(`admin/auth/webauthn/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    createInvite: (payload) => request('admin/auth/invites', { method: 'POST', body: payload })
  });

  const admin = Object.freeze({
    overview: () => request('admin/overview'),
    customers: (params) => request(`admin/customers${qs(params)}`),
    customer: (beastId) => request(`admin/customers/${encodeURIComponent(beastId)}`),
    revealPii: (beastId, reason) =>
      request(`admin/customers/${encodeURIComponent(beastId)}/reveal-pii`, { method: 'POST', body: { reason } }),
    setCustomerStatus: (beastId, payload) =>
      request(`admin/customers/${encodeURIComponent(beastId)}/status`, { method: 'POST', body: payload }),
    setCustomerKyc: (beastId, payload) =>
      request(`admin/customers/${encodeURIComponent(beastId)}/kyc`, { method: 'POST', body: payload }),
    wallets: () => request('admin/wallets'),
    freezeWallet: (walletId, payload) =>
      request(`admin/wallets/${encodeURIComponent(walletId)}/freeze`, { method: 'POST', body: payload }),
    funding: () => request('admin/funding'),
    createFunding: (payload, idempotencyKey) =>
      request('admin/funding', {
        method: 'POST',
        body: payload,
        idempotencyKey: idempotencyKey || makeIdempotencyKey('fnd')
      }),
    transactions: (params) => request(`admin/transactions${qs(params)}`),
    transaction: (reference) => request(`admin/transactions/${encodeURIComponent(reference)}`),
    exportTransactionsCsv: () =>
      request('admin/transactions/export.csv', { rawText: true, accept: 'text/csv' }),
    requestReversal: (reference, reason) =>
      request(`admin/transactions/${encodeURIComponent(reference)}/reverse`, { method: 'POST', body: { reason } }),
    approvals: (status) => request(`admin/approvals${qs({ status })}`),
    approveRequest: (id, reason) =>
      request(`admin/approvals/${encodeURIComponent(id)}/approve`, { method: 'POST', body: { reason } }),
    rejectRequest: (id, reason) =>
      request(`admin/approvals/${encodeURIComponent(id)}/reject`, { method: 'POST', body: { reason } }),
    audit: (params) => request(`admin/audit${qs(params)}`),
    verifyAudit: () => request('admin/audit/verify'),
    alerts: () => request('admin/alerts'),
    updateAlert: (id, payload) =>
      request(`admin/alerts/${encodeURIComponent(id)}/status`, { method: 'POST', body: payload }),
    staff: () => request('admin/staff'),
    requestRoleChange: (id, payload) =>
      request(`admin/staff/${encodeURIComponent(id)}/role`, { method: 'POST', body: payload }),
    revokeStaff: (id, reason) =>
      request(`admin/staff/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: { reason } }),
    securitySettings: () => request('admin/security-settings'),
    requestSecuritySettings: (payload) =>
      request('admin/security-settings/request', { method: 'POST', body: payload }),
    emergencyControl: (payload) => request('admin/emergency', { method: 'POST', body: payload })
  });

  window.BEAST_API = Object.freeze({
    baseUrl: API_BASE,
    makeIdempotencyKey,
    request,
    health: () => request('health'),
    auth,
    wallet,
    adminAuth,
    admin
  });
})();
