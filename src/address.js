// Which IP addresses may this tool connect to?
//
// Policy: an address is allowed only if it is ordinary public internet space.
//   IPv4: everything except the IANA special-purpose ranges below (deny-list).
//   IPv6: only global unicast 2000::/3 (allow-list), minus the special ranges
//         inside it. Everything else (loopback, link-local, unique-local,
//         multicast, IPv4-mapped, NAT64, ...) is denied by default.
//
// Sources: IANA IPv4 / IPv6 Special-Purpose Address Registries (RFC 6890 and
// later updates), RFC 9637 for 3fff::/20.

import net from 'node:net';

const IPV4_DENY = [
  ['0.0.0.0', 8, '"this network"'],
  ['10.0.0.0', 8, 'private (RFC 1918)'],
  ['100.64.0.0', 10, 'carrier-grade NAT (RFC 6598)'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local, includes cloud metadata 169.254.169.254'],
  ['172.16.0.0', 12, 'private (RFC 1918)'],
  ['192.0.0.0', 24, 'IETF protocol assignments'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, '6to4 relay anycast'],
  ['192.168.0.0', 16, 'private (RFC 1918)'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved, includes broadcast 255.255.255.255'],
];

const IPV6_DENY_INSIDE_GLOBAL = [
  ['2001::', 23, 'IETF protocol assignments, includes Teredo'],
  ['2001:db8::', 32, 'documentation'],
  ['2002::', 16, '6to4, can embed a private IPv4 address'],
  ['3fff::', 20, 'documentation (RFC 9637)'],
];

const deny = new net.BlockList();
for (const [addr, prefix] of IPV4_DENY) deny.addSubnet(addr, prefix, 'ipv4');
for (const [addr, prefix] of IPV6_DENY_INSIDE_GLOBAL) deny.addSubnet(addr, prefix, 'ipv6');

const globalUnicast = new net.BlockList();
globalUnicast.addSubnet('2000::', 3, 'ipv6');

/** Strip the [brackets] that URL.hostname puts around IPv6 literals. */
export function unbracket(host) {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

/**
 * True only for public internet addresses. Anything that is not a valid IP
 * literal returns false (fail closed).
 */
export function isPublicAddress(address) {
  const ip = unbracket(String(address)).split('%')[0]; // drop IPv6 zone id
  const version = net.isIP(ip);
  if (version === 4) return !deny.check(ip, 'ipv4');
  if (version === 6) {
    if (!globalUnicast.check(ip, 'ipv6')) return false;
    return !deny.check(ip, 'ipv6');
  }
  return false;
}
