'use server';

import { oauthFlows } from '@noctcore/auth/oauth';
import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { setCookieSpec } from '@/lib/cookies';
import { githubAuthorizeQuery } from '@/lib/github-authorize';
import { refused, withProof } from '@/lib/proof';
import { ROUTES } from '@/lib/routes';

// #region link
// Linking GitHub to this account: a fresh password first, then the browser
// goes to GitHub with a state cookie that binds the flow to it. The callback
// (src/app/auth/github/callback/route.ts) finishes it with this session.
export const linkGitHub = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const flows = oauthFlows(auth);

    if (flows === null) return refused('github_off', null);

    const result = await withProof(context, form, (session) =>
      flows.authorizeLink({ session, provider: 'github', meta: context.meta }),
    );

    if (!result.ok) return result;

    // Checked before the cookie is set: a URL that is not GitHub's authorize page throws.
    const query = githubAuthorizeQuery(result.value.url);

    await setCookieSpec(result.value.cookie);
    // GitHub's authorize page as a literal, with the query the plugin built.
    redirect(`https://github.com/login/oauth/authorize${query}`);
  },
);
// #endregion link

// Unlinking needs a fresh password too. An account without a password keeps
// its last sign-in method (`last_sign_in_method`).
export const unlinkGitHub = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const flows = oauthFlows(auth);

    if (flows === null) return refused('github_off', null);

    const result = await withProof(context, form, (session) =>
      flows.unlink({ session, provider: 'github', meta: context.meta }),
    );

    if (!result.ok) return result;

    revalidatePath(ROUTES.account);

    return { ok: true, message: 'GitHub is unlinked.' };
  },
);
