'use strict';

const jwt = require('jsonwebtoken');
const config = require('../config/config');
const { User } = require('../modules/users/user.model');
const { updateMyProfile } = require('../modules/users/user.service');
const authenticate = require('../shared/middlewares/authenticate');
const {
    connectTestDB,
    disconnectTestDB,
    clearCollections,
    createGroup,
    createCustomer,
} = require('./testHelpers');

beforeAll(connectTestDB);
afterAll(disconnectTestDB);
beforeEach(clearCollections);

const password = 'SecurePass@123';

async function createUser() {
    const group = await createGroup({
        name: 'Security Test',
        percentage: 0,
    });

    const user = await createCustomer({
        groupId: group._id,
        status: 'ACTIVE',
        verified: true,
        phone: '+201012345678',
    });

    user.password = password;
    await user.save();
    return User.findById(user._id);
}

function tokenFor(user, extra = {}) {
    return jwt.sign({
        id: String(user._id),
        role: user.role,
        mfa: true,
        authVersion: user.authVersion ?? 0,
        ...extra,
    }, config.jwt.secret, { expiresIn: '10m' });
}

function checkToken(token) {
    return new Promise(resolve => {
        authenticate({
            headers: { authorization: `Bearer ${token}` },
            method: 'GET',
            originalUrl: '/api/users/me',
        }, {}, error => resolve(error || null));
    });
}

test('rejects password changes without current password', async () => {
    const user = await createUser();

    await expect(updateMyProfile(user._id, {
        password: 'NewSecure@123',
    })).rejects.toMatchObject({
        code: 'INVALID_CURRENT_PASSWORD',
    });
});

test('rejects incorrect current password', async () => {
    const user = await createUser();

    await expect(updateMyProfile(user._id, {
        password: 'NewSecure@123',
        currentPassword: 'Incorrect123',
    })).rejects.toMatchObject({
        code: 'INVALID_CURRENT_PASSWORD',
    });
});

test('password change invalidates old sessions', async () => {
    const user = await createUser();
    const oldToken = tokenFor(user);

    expect(await checkToken(oldToken)).toBeNull();

    await updateMyProfile(user._id, {
        password: 'NewSecure@123',
        currentPassword: password,
    });

    const fresh = await User.findById(user._id)
        .select('+password');

    expect(await fresh.comparePassword('NewSecure@123')).toBe(true);
    expect(fresh.authVersion).toBe(user.authVersion + 1);
    expect(await checkToken(oldToken)).toMatchObject({
        statusCode: 401,
    });
});

test('rejects unverified email changes', async () => {
    const user = await createUser();

    await expect(updateMyProfile(user._id, {
        email: 'another@example.com',
    })).rejects.toMatchObject({
        code: 'EMAIL_CHANGE_VERIFICATION_REQUIRED',
    });
});

test('rejects JWT without mandatory MFA', async () => {
    const user = await createUser();

    expect(await checkToken(tokenFor(user, {
        mfa: undefined,
    }))).toMatchObject({ statusCode: 401 });
});

test('rejects legacy JWT without authVersion', async () => {
    const user = await createUser();

    expect(await checkToken(tokenFor(user, {
        authVersion: undefined,
    }))).toMatchObject({ statusCode: 401 });
});

test('ordinary profile update preserves session', async () => {
    const user = await createUser();
    const token = tokenFor(user);

    await updateMyProfile(user._id, {
        name: 'Updated Customer',
    });

    expect(await checkToken(token)).toBeNull();
});
