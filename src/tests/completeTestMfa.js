'use strict';

const auth = require('../modules/auth/auth.service');
const email = require('../services/email.service');

module.exports = async (start) => {
    const spy = jest.spyOn(email, 'sendTwoFactorOtpEmail')
        .mockResolvedValue();

    try {
        const challenge = await start();

        // Customers receive a normal session without OTP.
        // Every privileged role must still complete OTP.
        if (challenge.user?.role === 'CUSTOMER') {
            expect(challenge.requires2FA).not.toBe(true);
            expect(challenge.tempToken).toBeUndefined();
            expect(challenge.token).toBeDefined();
            expect(challenge.refresh).toBeDefined();
            expect(challenge.session).toBeDefined();
            expect(spy).not.toHaveBeenCalled();
            return challenge;
        }

        expect(challenge.requires2FA).toBe(true);
        expect(challenge.token).toBeUndefined();
        expect(spy).toHaveBeenCalledTimes(1);

        const result = await auth.verify2FA(
            challenge.tempToken,
            spy.mock.calls[0][1]
        );

        expect(result.token).toBeDefined();

        return result;
    } finally {
        spy.mockRestore();
    }
};
