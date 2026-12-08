'use strict';

const { User } = require('../../modules/users/user.model');
const { AppError } = require('../errors/AppError');
const catchAsync = require('../utils/catchAsync');

module.exports = catchAsync(async (req, res, next) => {
    if (req.user.role === 'ADMIN') return next();

    if (req.user.role !== 'SUPERVISOR') {
        throw new AppError('Access denied.', 403, 'FORBIDDEN');
    }

    const target = await User.findById(req.params.id || req.params.userId)
        .select('role');

    if (!target) {
        throw new AppError('User not found.', 404, 'USER_NOT_FOUND');
    }

    if (target.role !== 'CUSTOMER') {
        throw new AppError(
            'Only administrators can manage privileged accounts.',
            403,
            'PRIVILEGED_ACCOUNT_PROTECTED'
        );
    }

    next();
});
