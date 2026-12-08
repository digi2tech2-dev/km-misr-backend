'use strict';

const dns = require('node:dns');
const {
    create,
    validateUrl,
    isPublicIP,
    safeLookup,
} = require('../shared/utils/safeProviderHttp');

afterEach(() => jest.restoreAllMocks());

describe('Provider outbound security', () => {
    test.each([
        'http://example.com',
        'https://localhost',
        'https://127.0.0.1',
        'https://10.0.0.1',
        'https://169.254.169.254',
        'https://[::1]',
        'https://service.internal',
        'https://example.com:8443',
        'https://user:pass@example.com',
        'https://example.com.',
    ])('rejects prohibited URL %s', url => {
        expect(() => validateUrl(url))
            .toThrow('Outbound destination is not permitted');
    });

    test.each([
        '127.0.0.1',
        '10.0.0.1',
        '172.16.0.1',
        '192.168.1.1',
        '169.254.169.254',
        '100.64.0.1',
        '::1',
        '::ffff:127.0.0.1',
        'fc00::1',
        'fe80::1',
        '2001:db8::1',
    ])('rejects non-public IP %s', ip => {
        expect(isPublicIP(ip)).toBe(false);
    });

    test.each([
        '8.8.8.8',
        '1.1.1.1',
        '2606:4700:4700::1111',
    ])('accepts public IP %s', ip => {
        expect(isPublicIP(ip)).toBe(true);
    });

    test('accepts valid HTTPS provider URL', () => {
        expect(validateUrl('https://api.example.com/client/api').hostname)
            .toBe('api.example.com');
    });

    test('blocks DNS resolution to private IP', async () => {
        jest.spyOn(dns, 'lookup').mockImplementation(
            (_host, _options, callback) =>
                callback(null, [{ address: '127.0.0.1', family: 4 }])
        );

        await new Promise(resolve => {
            safeLookup('api.example.com', {}, error => {
                expect(error.code).toBe('SSRF_BLOCKED');
                resolve();
            });
        });
    });

    test('blocks mixed public and private DNS answers', async () => {
        jest.spyOn(dns, 'lookup').mockImplementation(
            (_host, _options, callback) =>
                callback(null, [
                    { address: '8.8.8.8', family: 4 },
                    { address: '10.0.0.1', family: 4 },
                ])
        );

        await new Promise(resolve => {
            safeLookup('api.example.com', {}, error => {
                expect(error.code).toBe('SSRF_BLOCKED');
                resolve();
            });
        });
    });

    test('returns a validated public DNS address', async () => {
        jest.spyOn(dns, 'lookup').mockImplementation(
            (_host, _options, callback) =>
                callback(null, [{ address: '8.8.8.8', family: 4 }])
        );

        await new Promise(resolve => {
            safeLookup('api.example.com', {}, (error, address, family) => {
                expect(error).toBeNull();
                expect(address).toBe('8.8.8.8');
                expect(family).toBe(4);
                resolve();
            });
        });
    });

    test('forces secure HTTP configuration', () => {
        const client = create({
            baseURL: 'https://api.example.com',
            proxy: true,
            maxRedirects: 10,
        });

        expect(client.defaults.proxy).toBe(false);
        expect(client.defaults.maxRedirects).toBe(0);
        expect(client.defaults.adapter).toBe('http');
        expect(client.defaults.httpsAgent.options.rejectUnauthorized)
            .toBe(true);
    });

    test.each([
        'https://other.example.com/profile',
        '//other.example.com/profile',
    ])('blocks absolute request URL %s', async url => {
        const client = create({
            baseURL: 'https://api.example.com',
        });

        await expect(client.get(url))
            .rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    });
});
