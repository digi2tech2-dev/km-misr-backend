'use strict';

const { AdminSession } = require('../modules/auth/adminSession');

module.exports = async (admin) => {
    const session = await AdminSession.create({
        userId: admin._id,
        agent: 'Jest test',
        expiresAt: new Date(Date.now() + 600000)
    });
    return String(session._id);
};
