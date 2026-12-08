'use strict';

const { User } = require('../modules/users/user.model');
const protect = require('../shared/middlewares/protectPrivilegedUser');

afterEach(() => jest.restoreAllMocks());

function run(actorRole, targetRole, params = { id: 'target' }) {
    jest.spyOn(User, 'findById').mockReturnValue({
        select: jest.fn().mockResolvedValue(
            targetRole ? { role: targetRole } : null
        ),
    });

    return new Promise(resolve => {
        protect(
            { user: { role: actorRole }, params },
            {},
            error => resolve(error || null)
        );
    });
}

test.each(['ADMIN', 'SUPERVISOR'])(
    'supervisor cannot modify %s accounts',
    async role => {
        const error = await run('SUPERVISOR', role);
        expect(error).toMatchObject({
            statusCode: 403,
            code: 'PRIVILEGED_ACCOUNT_PROTECTED',
        });
    }
);

test('supervisor can manage customer accounts', async () => {
    expect(await run('SUPERVISOR', 'CUSTOMER')).toBeNull();
});

test('administrator retains access', async () => {
    expect(await run('ADMIN', 'SUPERVISOR')).toBeNull();
});

test('customer cannot manage other accounts', async () => {
    expect(await run('CUSTOMER', 'CUSTOMER'))
        .toMatchObject({ statusCode: 403 });
});

test('supervisor cannot modify admin wallet', async () => {
    const error = await run(
        'SUPERVISOR',
        'ADMIN',
        { userId: 'target' }
    );

    expect(error).toMatchObject({ statusCode: 403 });
    expect(User.findById).toHaveBeenCalledWith('target');
});

test('unknown target is rejected', async () => {
    expect(await run('SUPERVISOR', null))
        .toMatchObject({ statusCode: 404 });
});
