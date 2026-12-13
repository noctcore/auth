// The page a mailed link opens. The HTML is what examples/basic serves
// (src/pages.ts): a GET spends nothing, the token is read from the fragment,
// and the POST that spends it runs on a click. The specs are the ones the
// route modules re-export, so the guide cannot show a page the example no
// longer serves. Importing the route modules themselves would load
// @noctcore/auth, which the docs site builds before the packages.
import { renderPage } from '../../../../examples/basic/src/pages';
import {
  INVITE_PAGE,
  RESET_PAGE,
  REVERT_PAGE,
  VERIFY_PAGE,
} from '../../../../examples/basic/src/routes/link-pages';

/** Placeholder for the per-response nonce `sendPage` draws. */
export const LINK_PAGE_NONCE = 'NONCE';

/** The four pages examples/basic serves for mailed fragment links. */
export const linkPages = {
  reset: RESET_PAGE,
  verify: VERIFY_PAGE,
  invite: INVITE_PAGE,
  revert: REVERT_PAGE,
} as const;

/** The reset page, the sample the guide shows. The other three swap `#spec`. */
export const linkPageHtml = renderPage(linkPages.reset, LINK_PAGE_NONCE);

/** The four specs, so a reader can see what changes between the flows. */
export const linkPageSpecBlock = JSON.stringify(linkPages, null, 2);

/**
 * Headers `sendPage` writes, plus `Cache-Control` from `enforceNoStore`
 * (the library's `NO_STORE` mark). `NONCE` replaces `${nonce}`.
 */
export const linkPageHeaders = {
  'content-type': 'text/html; charset=utf-8',
  'referrer-policy': 'no-referrer',
  'content-security-policy':
    "default-src 'none'; script-src 'nonce-NONCE'; style-src 'nonce-NONCE'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'cache-control': 'private, no-store',
} as const;

export const linkPageHeaderBlock = [
  `Content-Type: ${linkPageHeaders['content-type']}`,
  `Referrer-Policy: ${linkPageHeaders['referrer-policy']}`,
  `Content-Security-Policy: ${linkPageHeaders['content-security-policy']}`,
  `X-Frame-Options: ${linkPageHeaders['x-frame-options']}`,
  `X-Content-Type-Options: ${linkPageHeaders['x-content-type-options']}`,
  `Cache-Control: ${linkPageHeaders['cache-control']}`,
].join('\n');
