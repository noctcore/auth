// Other tabs of this app in the same browser share its cookies, so a sign-in
// or sign-out in one tab changes them all. A BroadcastChannel tells the
// others right away; it carries the event only, never a token.

export type TabEvent = 'signed-in' | 'signed-out';

const channel = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('auth-kit');

export function tellOtherTabs(event: TabEvent): void {
  channel?.postMessage(event);
}

export function onOtherTab(listener: (event: TabEvent) => void): void {
  channel?.addEventListener('message', (message: MessageEvent<unknown>) => {
    if (message.data === 'signed-in' || message.data === 'signed-out') listener(message.data);
  });
}
