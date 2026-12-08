'use strict';

const jwt = require('jsonwebtoken');
const config = require('../../config/config');
const { AppError, AuthenticationError } = require('../errors/AppError');
const catchAsync = require('../utils/catchAsync');
const { User, USER_STATUS } = require('../../modules/users/user.model');
const { ACTOR_ROLES } = require('../../modules/audit/audit.constants');

/**
 * Verifies the JWT in the Authorization header.
 * Attaches the full user document to req.user.
 *
 * Status enforcement:
 *   Only ACTIVE users pass this middleware.
 *   PENDING and REJECTED users receive 401 Unauthorized.
 *   (Business routes additionally use requireActiveUser for defence-in-depth.)
 */
const authenticate = catchAsync(async (req, res, next) => {
    // 1. Extract token
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')) {
        token = req.headers.authorization.split(' ')[1];
    }

    if (!token) {
        throw new AuthenticationError('No token provided. Please log in.');
    }

    // 2. Verify signature
    const decoded = jwt.verify(token, config.jwt.secret);

    // 2b. Reject 2FA-pending tokens — these must be consumed via /verify-2fa only
    if (decoded.purpose || decoded.mfa !== true) {
        throw new AuthenticationError(
            '2FA verification required. Please complete login via the /verify-2fa endpoint.'
        );
    }

    // 3. Confirm user still exists
    const currentUser = await User.findById(decoded.id);
    if (!currentUser || currentUser.deletedAt) {
        throw new AuthenticationError('The user belonging to this token no longer exists.');
    }

    if (!Number.isSafeInteger(decoded.authVersion) ||
        decoded.authVersion !== (currentUser.authVersion ?? 0)) {
        throw new AuthenticationError('Session expired. Please sign in again.');
    }

    // 4. Status gate — only ACTIVE users can use authenticated routes
    if (currentUser.status === USER_STATUS.REJECTED) {
        throw new AppError('Your account is blocked. Please contact customer support.', 401, 'ACCOUNT_BLOCKED');
    }
    if (currentUser.status !== USER_STATUS.ACTIVE) {
        // Use a generic message; do not expose the exact status to token holders
        throw new AuthenticationError(
            'Your account is not active. Contact an administrator.'
        );
    }

    const requestPath = String(req.originalUrl || req.url || '').split('?')[0];
    const isProfileCompletionUpdate = req.method === 'PATCH'
        && /\/users\/me\/?$/.test(requestPath);

    if (currentUser.profileCompletionRequired && !isProfileCompletionUpdate) {
        throw new AuthenticationError(
            'Profile completion is required before accessing the platform.'
        );
    }

    // 5. Attach to request
    if (decoded.sessionVersion === 1 || ['ADMIN', 'SUPERVISOR'].includes(currentUser.role)) {
        await require('../../modules/auth/adminSession').requireSession(currentUser._id, decoded.sid);
        req.adminSessionId = decoded.sid;
    }
    req.sessionId = decoded.sid;
    req.user = currentUser;
    req.profileCompletionOnly = Boolean(currentUser.profileCompletionRequired);

    /**
     * Audit context — available to any controller or service that receives `req`.
     * Services accept this as an optional parameter so they remain testable
     * without an HTTP request object.
     *
     * actorRole maps the Mongoose role string to the ACTOR_ROLES enum so we
     * have a single source of truth in audit.constants.js.
     */
    req.auditContext = {
        actorId: currentUser._id,
        actorRole: ACTOR_ROLES[currentUser.role] ?? currentUser.role,
        ipAddress: req.ip || null,
        userAgent: req.headers['user-agent'] || null,
    };

    next();
});

module.exports = authenticate;
