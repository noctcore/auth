import type { DeviceCodeOptions, DeviceLoginView } from '@noctcore/auth/device-code';

// The limits, written out. Pass them to deviceCode() beside store,
// verificationUri, clients and credential, or leave them out for the same
// values.
export const deviceCodeLimits = {
  // How long a login can be approved and polled; at most 15 minutes.
  ttl: '10m',
  // The poll interval the CLI is told to keep and the server enforces.
  interval: '5s',
  // Logins started per client IP.
  startsPerIp: { limit: 10, window: '15m' },
  // Code lookups and decisions per signed-in user and per client IP,
  // counted before the code is compared, right or wrong.
  approvalsPerUser: { limit: 10, window: '15m' },
  approvalsPerIp: { limit: 20, window: '15m' },
  // Code lookups and decisions across the whole site, right or wrong: a
  // full window refuses every one until it resets.
  approvalsSiteWide: { limit: 3000, window: '15m' },
} satisfies Partial<DeviceCodeOptions>;

// What an approval screen shows from `lookup`: who asks, from where, and
// whether that is this very address. The screen puts the warning first when
// it is not, and asks "I started this on my own device" as a control of its
// own, never checked by default.
export function approvalLines(login: DeviceLoginView): string[] {
  const from = [login.startedFrom.location, login.startedFrom.ip, login.startedFrom.userAgent]
    .filter(Boolean)
    .join(', ');

  return [
    `${login.client.name} on "${login.deviceName}" asks to sign in as you.`,
    `Started from ${from}.`,
    login.sameAddress
      ? 'That is the address you are on now.'
      : 'That is not the address you are on now. Approve only if you started this yourself, just now.',
  ];
}
