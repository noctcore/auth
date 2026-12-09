import { oauthFlows } from '@noctcore/auth/oauth';
import type { AppAuth } from './auth';

/** Returns the OAuth flows when the plugin was installed, else null (no cast). */
export function getOAuthFlows(auth: AppAuth) {
  return oauthFlows(auth);
}
