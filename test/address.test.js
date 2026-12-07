import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPublicAddress } from '../src/address.js';

const blocked = [
  '127.0.0.1', '127.255.255.254', '0.0.0.0', '10.1.2.3', '172.16.0.1', '172.31.255.255',
  '192.168.1.1', '169.254.169.254', '100.64.0.1', '198.18.0.1', '192.0.2.10',
  '224.0.0.1', '255.255.255.255',
  '::1', '::', '[::1]', 'fe80::1', 'fe80::1%eth0', 'fc00::1', 'fd12:3456::1', 'ff02::1',
  '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', // IPv4-mapped
  '64:ff9b::a9fe:a9fe',                                         // NAT64 of 169.254.169.254
  '2002:7f00:1::1',                                             // 6to4 of 127.0.0.1
  '2001:db8::1', '2001::1',
  'localhost', 'example.com', '', 'not an ip',                 // not IP literals: fail closed
];
const allowed = ['8.8.8.8', '1.1.1.1', '93.184.215.14', '172.32.0.1', '2606:4700:4700::1111', '[2a00:1450:4001::200e]'];

for (const ip of blocked) test(`blocks ${ip || '(empty)'}`, () => assert.equal(isPublicAddress(ip), false));
for (const ip of allowed) test(`allows ${ip}`, () => assert.equal(isPublicAddress(ip), true));
