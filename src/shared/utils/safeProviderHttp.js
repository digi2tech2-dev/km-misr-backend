'use strict';

const axios = require('axios');
const dns = require('node:dns');
const net = require('node:net');
const https = require('node:https');

const blocked4 = new net.BlockList();

for (const [address, prefix] of [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.88.99.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 3],
]) {
    blocked4.addSubnet(address, prefix, 'ipv4');
}

const global6 = new net.BlockList();
global6.addSubnet('2000::', 3, 'ipv6');

const blocked6 = new net.BlockList();
blocked6.addSubnet('2001::', 23, 'ipv6');
blocked6.addSubnet('2001:db8::', 32, 'ipv6');
blocked6.addSubnet('2002::', 16, 'ipv6');
blocked6.addSubnet('3fff::', 20, 'ipv6');

const denied = () => {
    const error = new Error('Outbound destination is not permitted.');
    error.code = 'SSRF_BLOCKED';
    return error;
};

function isPublicIP(address) {
    const family = net.isIP(address);

    if (family === 4) {
        return !blocked4.check(address, 'ipv4');
    }

    if (family === 6) {
        return global6.check(address, 'ipv6')
            && !blocked6.check(address, 'ipv6');
    }

    return false;
}

function validateUrl(raw) {
    let url;

    try {
        url = new URL(raw);
    } catch {
        throw denied();
    }

    const host = url.hostname.toLowerCase();

    if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        (url.port && url.port !== '443') ||
        net.isIP(host.replace(/^\[|\]$/g, '')) ||
        !host.includes('.') ||
        host.endsWith('.') ||
        /(^|\.)(localhost|local|internal|lan|test|invalid)$/.test(host)
    ) {
        throw denied();
    }

    return url;
}

function safeLookup(hostname, options, callback) {
    if (typeof options === 'number') {
        options = { family: options };
    }

    options = options || {};

    dns.lookup(hostname, {
        all: true,
        verbatim: true,
    }, (error, addresses) => {
        if (error) return callback(error);

        if (
            !addresses.length ||
            addresses.some(item => !isPublicIP(item.address))
        ) {
            return callback(denied());
        }

        const eligible = addresses.filter(
            item => !options.family || item.family === options.family
        );

        if (!eligible.length) return callback(denied());

        if (options.all) return callback(null, eligible);

        return callback(
            null,
            eligible[0].address,
            eligible[0].family
        );
    });
}

const agent = new https.Agent({
    lookup: safeLookup,
    rejectUnauthorized: true,
    keepAlive: false,
});

function create(options) {
    const base = validateUrl(options.baseURL);

    const client = axios.create({
        ...options,
        adapter: 'http',
        httpVersion: 1,
        proxy: false,
        maxRedirects: 0,
        httpsAgent: agent,
        lookup: safeLookup,
    });

    client.interceptors.request.use(config => {
        const raw = String(config.url || '');

        if (/^[a-z][a-z0-9+.-]*:/i.test(raw) ||
            raw.startsWith('//') ||
            raw.includes('\\')) {
            throw denied();
        }

        const currentBase = validateUrl(config.baseURL);

        if (currentBase.origin !== base.origin) {
            throw denied();
        }

        config.adapter = 'http';
        config.httpVersion = 1;
        config.proxy = false;
        config.maxRedirects = 0;
        config.httpsAgent = agent;
        config.lookup = safeLookup;
        config.socketPath = undefined;
        config.transport = undefined;

        return config;
    });

    return client;
}

module.exports = {
    create,
    validateUrl,
    isPublicIP,
    safeLookup,
};
