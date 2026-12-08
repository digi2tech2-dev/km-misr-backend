'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const config = require('../../config/config');
const { AdminSession } = require('./adminSession');
const { User, USER_STATUS } = require('../users/user.model');
const { AuthenticationError } = require('../../shared/errors/AppError');
const DAY = 86400000;
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const fresh = sid => `${sid}.${crypto.randomBytes(48).toString('hex')}`;
const fail = () => { throw new AuthenticationError('Session expired. Please sign in again.'); };

function signAccess(user, session) {
    return jwt.sign({ id: user._id, role: user.role, mfa: true, authVersion: user.authVersion ?? 0,
        sid: String(session._id), sessionVersion: 1 }, config.jwt.secret,
    { expiresIn: Math.min(900, Math.floor((session.expiresAt.getTime() - Date.now()) / 1000)) });
}

async function createSession(user, agent) {
    const session = new AdminSession({ userId: user._id, authVersion: user.authVersion ?? 0,
        agent: String(agent || '').slice(0, 512), expiresAt: new Date(Date.now() + 7 * DAY),
        idleExpiresAt: new Date(Date.now() + 3 * DAY) });
    const refresh = fresh(session._id);
    session.refreshHash = hash(refresh);
    await session.save();
    return { token: signAccess(user, session), refresh, session };
}

async function rotate(refresh, requestId = crypto.randomBytes(32).toString('hex')) {
    if (typeof refresh !== 'string' || !/^[a-f0-9]{24}\.[a-f0-9]{96}$/.test(refresh)) return fail();
    if (typeof requestId !== 'string' || !/^[a-f0-9]{64}$/.test(requestId)) return fail();
    const sid = refresh.split('.')[0];
    const digest = hash(refresh);
    const session = await AdminSession.findById(sid).select('+refreshHash +usedRefreshHashes +rotationRequestHash +rotationPreviousHash');
    if (!session || session.revokedAt) return fail();
    const next = `${sid}.${crypto.createHmac('sha384', config.jwt.secret)
        .update(`km-refresh-v1|${refresh}|${requestId}`).digest('hex')}`;
    const retry = session.rotationPreviousHash === digest && session.rotationRequestHash === hash(requestId)
        && session.rotatedAt && Date.now() - session.rotatedAt.getTime() < 30000
        && session.refreshHash === hash(next);
    if ((session.usedRefreshHashes || []).includes(digest) && !retry) {
        await AdminSession.updateOne({ _id: sid }, { $set: { revokedAt: new Date() } });
        return fail();
    }
    if ((!retry && session.refreshHash !== digest) || session.expiresAt <= new Date() || session.idleExpiresAt <= new Date()) return fail();
    const user = await User.findById(session.userId);
    if (!user || user.deletedAt || user.status !== USER_STATUS.ACTIVE ||
        session.authVersion !== (user.authVersion ?? 0)) return fail();
    // Only the exact operation may replay its result for 30 seconds. No idle or absolute extension.
    if (retry) return { token: signAccess(user, session), refresh: next, session };
    const now = new Date();
    const updated = await AdminSession.findOneAndUpdate({ _id: sid, refreshHash: digest, revokedAt: null,
        expiresAt: { $gt: now }, idleExpiresAt: { $gt: now } }, {
        $set: { refreshHash: hash(next), lastActive: now,
            rotationRequestHash: hash(requestId), rotationPreviousHash: digest, rotatedAt: now,
            idleExpiresAt: new Date(Math.min(now.getTime() + 3 * DAY, session.expiresAt.getTime())) },
        $push: { usedRefreshHashes: digest },
    }, { new: true });
    // Re-read a racing winner. Identical operations get the same result; different ones
    // are rejected as reuse by the normal check above.
    if (!updated) {
        return rotate(refresh, requestId);
    }
    return { token: signAccess(user, updated), refresh: next, session: updated };
}

async function revoke(refresh) {
    if (typeof refresh !== 'string' || !/^[a-f0-9]{24}\.[a-f0-9]{96}$/.test(refresh)) return;
    await AdminSession.updateOne({ _id: refresh.split('.')[0],
        $or: [{ refreshHash: hash(refresh) }, { usedRefreshHashes: hash(refresh) }] },
    { $set: { revokedAt: new Date() } });
}

async function revokeAccess(token) {
    let claims;
    try { claims = jwt.verify(token || '', config.jwt.secret); } catch { return; }
    if (claims.purpose || claims.mfa !== true || !/^[a-f0-9]{24}$/.test(claims.sid || '')) return;
    await AdminSession.updateOne({ _id: claims.sid, userId: claims.id }, { $set: { revokedAt: new Date() } });
}

module.exports = { createSession, rotate, revoke, revokeAccess, signAccess };
