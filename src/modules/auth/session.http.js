'use strict';
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const config = require('../../config/config');
const sessions = require('./session.service');
const Nonce = require('./oauthStateNonce.model');
const { AuthenticationError } = require('../../shared/errors/AppError');
const options = { httpOnly: true, secure: true, sameSite: 'lax', path: '/api/auth' };
const COOKIE = '__Secure-km-refresh';
const OAUTH = '__Secure-km-oauth';
const CSRF = '__Secure-km-csrf';
function cookie(req, name = COOKIE) {
    const entry = String(req.headers?.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(`${name}=`));
    if (!entry) return null;
    try { return decodeURIComponent(entry.slice(name.length + 1)); } catch { return null; }
}
function allowedRequest(req) {
    const allowed = config.cors.allowedOrigins.split(',').map(s => s.trim()).filter(Boolean);
    return allowed.includes(req.get('origin'))
        && !Object.keys(req.body || {}).some(k => /refresh/i.test(k))
        && !Object.keys(req.query || {}).some(k => /refresh/i.test(k));
}
const denied = res => res.status(403).json({ success: false, message: 'Request not allowed.' });
function protectOrigin(req, res, next) {
    if (!allowedRequest(req) || req.get('x-km-csrf') !== '1') return denied(res);
    res.set('Cache-Control', 'no-store');
    next();
}
function binding(req) {
    const refresh = cookie(req);
    if (/^[a-f0-9]{24}\.[a-f0-9]{96}$/.test(refresh || '')) return refresh.split('.')[0];
    // Legacy access tokens receive only a CSRF capability for logout, never refresh.
    try {
        const raw = String(req.get('authorization') || '').replace(/^Bearer /, '');
        const claims = jwt.verify(raw, config.jwt.secret);
        if (claims.purpose || claims.mfa !== true) return null;
        return claims.sid || `legacy:${crypto.createHash('sha256').update(raw).digest('hex')}`;
    } catch { return null; }
}
function validCsrf(token, sid) {
    try {
        const claims = jwt.verify(token, config.jwt.secret, { algorithms: ['HS256'] });
        return claims.purpose === 'session-csrf' && claims.sid === sid && typeof claims.nonce === 'string';
    } catch { return false; }
}
function issueCsrf(res, sid, maxAge = 7 * 86400000) {
    const token = jwt.sign({ purpose: 'session-csrf', sid, nonce: crypto.randomBytes(32).toString('hex') },
        config.jwt.secret, { algorithm: 'HS256', expiresIn: Math.max(1, Math.floor(maxAge / 1000)) });
    res.cookie(CSRF, token, { ...options, maxAge });
    return token;
}
function csrf(req, res) {
    const sid = binding(req);
    if (!sid) return denied(res);
    const existing = cookie(req, CSRF);
    const csrfToken = validCsrf(existing, sid) ? existing : issueCsrf(res, sid);
    res.set('Cache-Control', 'no-store').json({ success: true, data: { csrfToken } });
}
function protect(req, res, next) {
    if (!allowedRequest(req)) return denied(res);
    const header = req.get('x-km-csrf');
    const stored = cookie(req, CSRF);
    const sid = binding(req);
    if (!sid || typeof header !== 'string' || !stored || Buffer.byteLength(header) !== Buffer.byteLength(stored) ||
        !crypto.timingSafeEqual(Buffer.from(header), Buffer.from(stored)) || !validCsrf(header, sid)) return denied(res);
    res.set('Cache-Control', 'no-store');
    next();
}
function attach(res, result) {
    res.set('Cache-Control', 'no-store');
    if (result.refresh) {
        res.cookie(COOKIE, result.refresh, { ...options,
            maxAge: Math.max(0, Math.min(result.session.idleExpiresAt, result.session.expiresAt) - Date.now()) });
    }
    const { refresh, session, ...publicResult } = result;
    if (refresh) publicResult.csrfToken = issueCsrf(res, String(session._id), Math.max(1, session.expiresAt - Date.now()));
    return publicResult;
}
async function stageOAuth(res, result) {
    // Customer Google sign-ins now receive a full session immediately; persist its
    // refresh/CSRF cookies before staging the one-time OAuth result for the frontend.
    const publicResult = result.refresh ? attach(res, result) : result;
    const user = result.user ? {
        id: String(result.user._id || result.user.id || ''),
        _id: String(result.user._id || result.user.id || ''),
        name: result.user.name,
        email: result.user.email,
        role: result.user.role,
        status: result.user.status,
        country: result.user.country,
        currency: result.user.currency,
        phone: result.user.phone,
        profileCompletionRequired: Boolean(result.user.profileCompletionRequired),
    } : undefined;
    const nonce = crypto.randomBytes(32).toString('hex');
    await Nonce.create({ nonce: crypto.createHash('sha256').update(nonce).digest('hex'), expiresAt: new Date(Date.now() + 300000) });
    const payload = { purpose: 'oauth-result', nonce, result: {
        token: publicResult.token,
        requires2FA: result.requires2FA, tempToken: result.tempToken, email: result.email,
        status: result.status || (result.user?.status === 'PENDING' ? 'pending' : undefined), completionToken: result.completionToken,
        user,
    } };
    res.cookie(OAUTH, jwt.sign(payload, config.jwt.secret, { expiresIn: '5m' }), { ...options, maxAge: 300000 });
}
async function consumeOAuth(req, res) {
    res.clearCookie(OAUTH, options);
    let decoded;
    try { decoded = jwt.verify(cookie(req, OAUTH) || '', config.jwt.secret); } catch { throw new AuthenticationError('Please sign in again.'); }
    if (decoded.purpose !== 'oauth-result' || typeof decoded.nonce !== 'string') throw new AuthenticationError('Please sign in again.');
    const consumed = await Nonce.findOneAndDelete({ nonce: crypto.createHash('sha256').update(decoded.nonce).digest('hex'), expiresAt: { $gt: new Date() } });
    if (!consumed) throw new AuthenticationError('Please sign in again.');
    return decoded.result;
}
module.exports = { cookie, protect, protectOrigin, csrf, attach, stageOAuth, consumeOAuth,
    clear: res => { res.clearCookie(COOKIE, options); res.clearCookie(CSRF, options); }, sessions };
