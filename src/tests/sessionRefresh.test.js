'use strict';
jest.mock('../modules/auth/nativeGoogle.service', () => ({ verifyNativeGoogleIdToken: jest.fn() }));
jest.mock('../modules/auth/googleOAuth.service', () => ({ resolveGoogleUser: jest.fn() }));
const jwt = require('jsonwebtoken');
const config = require('../config/config');
const { AdminSession, activeSession } = require('../modules/auth/adminSession');
const sessions = require('../modules/auth/session.service');
const http = require('../modules/auth/session.http');
const { User } = require('../modules/users/user.model');
const { connectTestDB, disconnectTestDB, clearCollections, createCustomer: factoryCustomer, createAdmin, createGroup } = require('./testHelpers');
const createCustomer = async (overrides = {}) => factoryCustomer({ groupId: (await createGroup())._id,
    phone: '+201012345678', country: 'EG', currency: 'EGP', ...overrides });
const DAY = 86400000;
beforeAll(connectTestDB);
afterAll(disconnectTestDB);
beforeEach(clearCollections);

function responseMock() {
    return { set: jest.fn().mockReturnThis(), cookie: jest.fn(), clearCookie: jest.fn(),
        status: jest.fn().mockReturnThis(), json: jest.fn(), sendStatus: jest.fn() };
}
function sessionRequest(refresh, csrfToken, header = csrfToken) {
    return { body: {}, query: {}, headers: { cookie: `__Secure-km-refresh=${refresh}; __Secure-km-csrf=${csrfToken}` },
        get: name => ({ origin: config.cors.allowedOrigins.split(',')[0].trim(), 'x-km-csrf': header,
            'x-km-refresh-id': 'e'.repeat(64) })[name] };
}

test('access expires after 15 minutes; database contains only refresh hashes', async () => {
    const user = await createCustomer();
    const result = await sessions.createSession(user, 'test');
    const claims = jwt.verify(result.token, config.jwt.secret);
    expect(claims.exp - claims.iat).toBe(900);
    expect(claims.sid).toBe(String(result.session._id));
    expect(() => jwt.verify(result.token, config.jwt.secret, { clockTimestamp: claims.exp })).toThrow();
    const stored = await AdminSession.findById(claims.sid).select('+refreshHash');
    expect(stored.refreshHash).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.stringify(stored)).not.toContain(result.refresh);
});

test('OAuth callback stages customer session cookies and returns the access token once', async () => {
    const user = await createCustomer();
    const session = await sessions.createSession(user, 'google-agent');
    const res = responseMock();

    await http.stageOAuth(res, { ...session, user: user.toSafeObject() });

    const cookies = new Map(res.cookie.mock.calls.map(([name, value]) => [name, value]));
    expect(cookies.has('__Secure-km-refresh')).toBe(true);
    expect(cookies.has('__Secure-km-csrf')).toBe(true);
    expect(cookies.has('__Secure-km-oauth')).toBe(true);

    const consumeRes = responseMock();
    const result = await http.consumeOAuth({ headers: {
        cookie: `__Secure-km-oauth=${encodeURIComponent(cookies.get('__Secure-km-oauth'))}`,
    } }, consumeRes);
    expect(result.token).toBe(session.token);
    expect(result.user.email).toBe(user.email);
});

test('rotation rejects reuse and revokes only the affected session', async () => {
    const user = await createCustomer();
    const first = await sessions.createSession(user);
    const other = await sessions.createSession(user);
    const next = await sessions.rotate(first.refresh);
    expect(next.refresh).not.toBe(first.refresh);
    expect(next.session.expiresAt).toEqual(first.session.expiresAt);
    await expect(sessions.rotate(first.refresh)).rejects.toThrow();
    await expect(sessions.rotate(next.refresh)).rejects.toThrow();
    expect(await activeSession(user._id, first.session._id)).toBeNull();
    await expect(sessions.rotate(other.refresh)).resolves.toHaveProperty('token');
});

test.each(['idleExpiresAt', 'expiresAt'])('%s is enforced without waiting for Mongo TTL', async field => {
    const result = await sessions.createSession(await createCustomer());
    await AdminSession.updateOne({ _id: result.session._id }, { $set: { [field]: new Date(Date.now() - 1) } });
    await expect(sessions.rotate(result.refresh)).rejects.toThrow();
});

test('idle lifetime is three days and absolute lifetime is seven days', async () => {
    const before = Date.now();
    const result = await sessions.createSession(await createCustomer());
    expect(result.session.idleExpiresAt.getTime() - before).toBeGreaterThanOrEqual(3 * DAY);
    expect(result.session.expiresAt.getTime() - before).toBeGreaterThanOrEqual(7 * DAY);
    await AdminSession.updateOne({ _id: result.session._id }, { $set: { expiresAt: new Date(Date.now() + DAY) } });
    const next = await sessions.rotate(result.refresh);
    expect(next.session.idleExpiresAt).toEqual(next.session.expiresAt);
});

test('concurrent refresh has one winner and detects the repeated credential', async () => {
    const result = await sessions.createSession(await createCustomer());
    const results = await Promise.allSettled([sessions.rotate(result.refresh), sessions.rotate(result.refresh)]);
    expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1);
    expect((await AdminSession.findById(result.session._id)).revokedAt).toBeTruthy();
});

test('logout, administrative deletion and authVersion invalidate refresh', async () => {
    const user = await createCustomer();
    const first = await sessions.createSession(user);
    await sessions.revoke(first.refresh);
    await expect(sessions.rotate(first.refresh)).rejects.toThrow();
    const second = await sessions.createSession(user);
    await AdminSession.deleteOne({ _id: second.session._id });
    await expect(sessions.rotate(second.refresh)).rejects.toThrow();
    const third = await sessions.createSession(user);
    await User.updateOne({ _id: user._id }, { $inc: { authVersion: 1 } });
    await expect(sessions.rotate(third.refresh)).rejects.toThrow();
});

test('legacy access token cannot be exchanged for refresh', async () => {
    const user = await createCustomer();
    const token = jwt.sign({ id: user._id, mfa: true, authVersion: 0 }, config.jwt.secret, { expiresIn: '7d' });
    await expect(sessions.rotate(token)).rejects.toThrow();
    const authenticate = require('../shared/middlewares/authenticate');
    const error = await new Promise(resolve => authenticate({ headers: { authorization: `Bearer ${token}` },
        method: 'GET', originalUrl: '/api/users/me' }, {}, resolve));
    expect(error).toBeUndefined();
});

test('HTTP response hides refresh and sets secure cookie; CSRF rejects untrusted origins', async () => {
    const result = await sessions.createSession(await createCustomer());
    const res = { set: jest.fn(), cookie: jest.fn(), status: jest.fn().mockReturnThis(), json: jest.fn() };
    const body = http.attach(res, result);
    expect(body.refresh).toBeUndefined();
    expect(body.session).toBeUndefined();
    expect(res.cookie).toHaveBeenCalledWith('__Secure-km-refresh', result.refresh,
        expect.objectContaining({ httpOnly: true, secure: true, sameSite: 'lax' }));
    const next = jest.fn();
    http.protect({ get: name => name === 'origin' ? 'https://attacker.invalid' : '1' }, res, next);
    expect(res.status).toHaveBeenCalledWith(403);
    expect(next).not.toHaveBeenCalled();
});

test('Google callback result uses a one-time HttpOnly cookie without a session before MFA', async () => {
    const res = { cookie: jest.fn(), clearCookie: jest.fn() };
    await http.stageOAuth(res, { requires2FA: true, tempToken: 'challenge', email: 'a@test.com' });
    const [name, value, options] = res.cookie.mock.calls[0];
    expect(options).toMatchObject({ secure: true, httpOnly: true, sameSite: 'lax' });
    const req = { headers: { cookie: `${name}=${value}` } };
    expect(await http.consumeOAuth(req, res)).toMatchObject({ requires2FA: true, tempToken: 'challenge' });
    await expect(http.consumeOAuth(req, res)).rejects.toThrow();
    expect(await AdminSession.countDocuments()).toBe(0);
});


test.each(['ADMIN', 'SUPERVISOR'])(
    'Google sign-in enforces MFA before creating a %s session',
    async role => {
        const auth = require('../modules/auth/auth.service');
        const email = require('../services/email.service');
        const spy = jest.spyOn(email, 'sendTwoFactorOtpEmail').mockResolvedValue();

        try {
            const user = await createCustomer({
                role,
                googleId: `google-${role}`,
            });

            const challenge = await auth.loginWithGoogle(user);

            expect(challenge.requires2FA).toBe(true);
            expect(challenge.refresh).toBeUndefined();
            expect(await AdminSession.countDocuments()).toBe(0);

            const claims = jwt.decode(challenge.tempToken);
            expect(claims.exp - claims.iat).toBe(300);

            await expect(
                auth.verify2FA(challenge.tempToken, 'invalid')
            ).rejects.toThrow();

            const result = await auth.verify2FA(
                challenge.tempToken,
                spy.mock.calls[0][1]
            );

            expect(result.refresh).toBeTruthy();
            expect(await activeSession(user._id, result.session._id)).toBeTruthy();
        } finally {
            spy.mockRestore();
        }
    }
);

test('Google CUSTOMER login creates a session without OTP', async () => {
    const auth = require('../modules/auth/auth.service');
    const email = require('../services/email.service');
    const spy = jest.spyOn(email, 'sendTwoFactorOtpEmail').mockResolvedValue();

    try {
        const user = await createCustomer({
            googleId: 'google-customer-no-otp',
        });

        const result = await auth.loginWithGoogle(user);

        expect(result.requires2FA).toBeUndefined();
        expect(result.tempToken).toBeUndefined();
        expect(result.token).toBeTruthy();
        expect(result.refresh).toBeTruthy();
        expect(result.user.role).toBe('CUSTOMER');
        expect(spy).not.toHaveBeenCalled();
        expect(await AdminSession.countDocuments()).toBe(1);
        expect(await activeSession(user._id, result.session._id)).toBeTruthy();
    } finally {
        spy.mockRestore();
    }
});


test('Native Google CUSTOMER login bypasses OTP and sets refresh only as a cookie', async () => {
    const native = require('../modules/auth/nativeGoogle.service');
    const google = require('../modules/auth/googleOAuth.service');
    const controller = require('../modules/auth/auth.controller');
    const email = require('../services/email.service');
    const spy = jest.spyOn(email, 'sendTwoFactorOtpEmail').mockResolvedValue();

    const user = await createCustomer({ googleId: 'native-google-customer' });
    native.verifyNativeGoogleIdToken.mockResolvedValue({ id: 'native-google-customer' });
    google.resolveGoogleUser.mockResolvedValue({ user });

    const invoke = (handler, body) => new Promise((resolve, reject) => {
        const res = {
            set: jest.fn(),
            cookie: jest.fn(),
            status: jest.fn().mockReturnThis(),
            json: response => resolve({ response, res }),
        };
        handler({ body, get: () => 'native-agent' }, res, reject);
    });

    try {
        const first = await invoke(controller.nativeGoogleLogin, {
            idToken: 'verified-native-id-token',
        });

        expect(first.response.data.requires2FA).toBeUndefined();
        expect(first.response.data.token).toBeTruthy();
        expect(first.response.data.refresh).toBeUndefined();
        expect(first.response.data.refreshToken).toBeUndefined();

        expect(first.res.cookie).toHaveBeenCalledWith(
            '__Secure-km-refresh',
            expect.any(String),
            expect.objectContaining({
                httpOnly: true,
                secure: true,
                sameSite: 'lax',
            })
        );

        expect(spy).not.toHaveBeenCalled();
        expect(await AdminSession.countDocuments()).toBe(1);
    } finally {
        spy.mockRestore();
    }
});

test('Native Google ADMIN login still requires OTP before issuing a session', async () => {
    const native = require('../modules/auth/nativeGoogle.service');
    const google = require('../modules/auth/googleOAuth.service');
    const controller = require('../modules/auth/auth.controller');
    const email = require('../services/email.service');
    const spy = jest.spyOn(email, 'sendTwoFactorOtpEmail').mockResolvedValue();

    const user = await createAdmin({
        googleId: 'native-google-admin',
        country: 'EG',
        currency: 'EGP',
        phone: '+201012345678',
        profileCompletedAt: new Date(),
    });

    native.verifyNativeGoogleIdToken.mockResolvedValue({ id: 'native-google-admin' });
    google.resolveGoogleUser.mockResolvedValue({ user });

    const invoke = (handler, body) => new Promise((resolve, reject) => {
        const res = {
            set: jest.fn(),
            cookie: jest.fn(),
            status: jest.fn().mockReturnThis(),
            json: response => resolve({ response, res }),
        };
        handler({ body, get: () => 'native-agent' }, res, reject);
    });

    try {
        const first = await invoke(controller.nativeGoogleLogin, {
            idToken: 'verified-native-admin-id-token',
        });

        expect(first.response.data.requires2FA).toBe(true);
        expect(first.response.data.tempToken).toBeTruthy();
        expect(first.res.cookie).not.toHaveBeenCalled();
        expect(await AdminSession.countDocuments()).toBe(0);
        expect(spy).toHaveBeenCalledTimes(1);

        const verified = await invoke(controller.verify2FA, {
            tempToken: first.response.data.tempToken,
            code: spy.mock.calls[0][1],
        });

        expect(verified.response.data.token).toBeTruthy();
        expect(verified.response.data.refresh).toBeUndefined();
        expect(verified.response.data.refreshToken).toBeUndefined();

        expect(verified.res.cookie).toHaveBeenCalledWith(
            '__Secure-km-refresh',
            expect.any(String),
            expect.objectContaining({
                httpOnly: true,
                secure: true,
                sameSite: 'lax',
            })
        );

        expect(await AdminSession.countDocuments()).toBe(1);
    } finally {
        spy.mockRestore();
    }
});

test('refresh CSRF requires both a trusted Origin and a session-bound token', async () => {
    const session = await sessions.createSession(await createCustomer());
    const res = responseMock();
    const { csrfToken } = http.attach(res, session);
    const req = sessionRequest(session.refresh, csrfToken);
    const next = jest.fn();
    http.protect(req, res, next);
    expect(next).toHaveBeenCalledTimes(1);
    http.protect({ ...req, get: name => name === 'origin' ? req.get(name) : undefined }, res, next);
    http.protect({ ...req, body: { refreshToken: 'forbidden' } }, res, next);
    http.protect({ ...req, query: { refreshToken: 'forbidden' } }, res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res.status).toHaveBeenCalledTimes(3);
});

test('identical concurrent operations return the same refresh without false reuse revocation', async () => {
    const first = await sessions.createSession(await createCustomer());
    const operation = 'a'.repeat(64);
    const [a, b] = await Promise.all([sessions.rotate(first.refresh, operation), sessions.rotate(first.refresh, operation)]);
    expect(a.refresh).toBe(b.refresh);
    expect(a.session.expiresAt).toEqual(first.session.expiresAt);
    expect(b.session.expiresAt).toEqual(first.session.expiresAt);
    const retry = await sessions.rotate(first.refresh, operation);
    expect(retry.refresh).toBe(a.refresh);
    expect(retry.session.idleExpiresAt).toEqual(a.session.idleExpiresAt);
    expect(await activeSession(first.session.userId, first.session._id)).toBeTruthy();
    const stored = await AdminSession.findById(first.session._id).select('+refreshHash +usedRefreshHashes +rotationRequestHash');
    expect(JSON.stringify(stored)).not.toContain(a.refresh);
    expect(JSON.stringify(stored)).not.toContain(operation);
    // A thief with the old token cannot use a different operation to get this result.
    await expect(sessions.rotate(first.refresh, 'b'.repeat(64))).rejects.toThrow();
    expect(await activeSession(first.session.userId, first.session._id)).toBeNull();
});

test('idempotency expires after 30 seconds and never bypasses absolute expiration', async () => {
    const first = await sessions.createSession(await createCustomer());
    const operation = 'c'.repeat(64);
    await sessions.rotate(first.refresh, operation);
    await AdminSession.updateOne({ _id: first.session._id }, { $set: { rotatedAt: new Date(Date.now() - 31000) } });
    await expect(sessions.rotate(first.refresh, operation)).rejects.toThrow();
    const second = await sessions.createSession(await User.findById(first.session.userId));
    await sessions.rotate(second.refresh, operation);
    await AdminSession.updateOne({ _id: second.session._id }, { $set: { expiresAt: new Date(Date.now() - 1) } });
    await expect(sessions.rotate(second.refresh, operation)).rejects.toThrow();
});

test('CSRF missing, incorrect, forged, or bound to another session is rejected', async () => {
    const user = await createCustomer();
    const a = await sessions.createSession(user), b = await sessions.createSession(user);
    const csrfA = http.attach(responseMock(), a).csrfToken;
    const csrfB = http.attach(responseMock(), b).csrfToken;
    const next = jest.fn(), res = responseMock();
    const missing = sessionRequest(a.refresh, csrfA);
    missing.get = name => name === 'x-km-csrf' ? undefined : sessionRequest(a.refresh, csrfA).get(name);
    for (const req of [missing, sessionRequest(a.refresh, csrfA, 'wrong'), sessionRequest(a.refresh, csrfB),
        sessionRequest(a.refresh, `${csrfA.slice(0, -8)}forgedxx`),
        { ...sessionRequest(a.refresh, csrfA), headers: { cookie: `__Secure-km-refresh=${a.refresh}` } }]) {
        http.protect(req, res, next);
    }
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledTimes(5);
});

test('HTTP refresh and logout succeed only with the correct session CSRF and immediately invalidate access', async () => {
    const express = require('express');
    const controller = require('../modules/auth/auth.controller');
    const authenticate = require('../shared/middlewares/authenticate');
    const app = express();
    app.use(express.json());
    app.post('/csrf', http.protectOrigin, http.csrf);
    app.post('/refresh', http.protect, controller.refresh);
    app.post('/logout', http.protect, controller.logout);
    app.use((error, _req, res, _next) => res.status(error.statusCode || 500).json({ success: false }));
    const server = await new Promise(resolve => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    const origin = config.cors.allowedOrigins.split(',')[0].trim();
    const base = `http://127.0.0.1:${server.address().port}`;
    const initial = await sessions.createSession(await createCustomer());
    const absolute = initial.session.expiresAt;
    let cookies = `__Secure-km-refresh=${initial.refresh}`;
    const post = (path, csrfToken, extra = {}) => fetch(`${base}/${path}`, { method: 'POST',
        headers: { Origin: origin, Cookie: cookies, 'X-KM-CSRF': csrfToken, ...extra } });
    try {
        expect((await post('refresh', '1')).status).toBe(403);
        expect((await post('logout', '1')).status).toBe(403);
        const csrfResponse = await post('csrf', '1');
        const csrfToken = (await csrfResponse.json()).data.csrfToken;
        cookies += `; __Secure-km-csrf=${csrfToken}`;
        expect((await post('refresh', csrfToken)).status).toBe(400);
        const refreshed = await post('refresh', csrfToken, { 'X-KM-Refresh-Id': 'f'.repeat(64) });
        expect(refreshed.status).toBe(200);
        const result = (await refreshed.json()).data;
        const setCookies = refreshed.headers.getSetCookie();
        cookies = setCookies.map(value => value.split(';')[0]).join('; ');
        expect(result.refresh).toBeUndefined();
        expect((await AdminSession.findById(initial.session._id)).expiresAt).toEqual(absolute);
        expect((await post('logout', result.csrfToken)).status).toBe(204);
        const error = await new Promise(resolve => authenticate({ headers: { authorization: `Bearer ${result.token}` },
            method: 'GET', originalUrl: '/api/users/me' }, {}, resolve));
        expect(error.statusCode).toBe(401);
    } finally { await new Promise(resolve => server.close(resolve)); }
});
