/**
 * Where each changeset came from: the commit that added it, the pull request
 * that merged that commit and the issues the pull request closes, so the notes
 * link the PR and the data records the issues.
 *
 * The GitHub part is behind the `GitHubApi` interface so tests run offline. A
 * lookup that fails is reported through `warn` and leaves the field empty: a
 * missing link must not stop a Version Packages PR from being opened, and the
 * owner sees the gap in its diff.
 */
import type { Origin } from './notes.js';

export interface GitHubApi {
  /** The merged pull request that brought a commit to the default branch, if any. */
  pullForCommit(sha: string): Promise<number | null>;
  /** The issues a pull request closes when it merges. */
  closingIssues(pr: number): Promise<number[]>;
  /** When the release for a tag was published (ISO 8601), if it exists. */
  releaseDate(tag: string): Promise<string | null>;
}

export interface OriginDeps {
  /** The commit that added `.changeset/<id>.md`, or null when git does not know it. */
  readonly addingCommit: (id: string) => string | null;
  readonly github: GitHubApi | null;
  readonly warn: (message: string) => void;
}

export interface FullOrigin extends Origin {
  readonly pr: number | null;
  readonly issues: readonly number[];
  readonly commit: string | null;
}

export async function resolveOrigins(
  ids: readonly string[],
  deps: OriginDeps,
): Promise<Record<string, FullOrigin>> {
  const origins: Record<string, FullOrigin> = {};

  if (deps.github === null && ids.length > 0)
    deps.warn('no GITHUB_TOKEN or GH_TOKEN: the notes will have no PR links');

  for (const id of ids) {
    const commit = deps.addingCommit(id);
    let pr: number | null = null;
    let issues: number[] = [];

    if (commit !== null && deps.github !== null) {
      try {
        pr = await deps.github.pullForCommit(commit);
        issues = pr === null ? [] : await deps.github.closingIssues(pr);
      } catch (error) {
        deps.warn(`could not look up the PR of ${id} (${commit}): ${String(error)}`);
      }
    }

    origins[id] = { pr, issues, commit };
  }

  return origins;
}

export interface FetchResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}

type Fetch = (
  url: string,
  init: { headers: Record<string, string>; method?: string; body?: string; signal: AbortSignal },
) => Promise<FetchResponse>;

/** The GitHub REST and GraphQL calls, with native fetch. */
export function githubApi(options: {
  readonly token: string;
  readonly repo: string;
  readonly fetch?: Fetch;
  readonly apiUrl?: string;
  /** How long one call may take before it fails like a network error. */
  readonly timeoutMs?: number;
}): GitHubApi {
  const fetchFn: Fetch = options.fetch ?? fetch;
  const api = options.apiUrl ?? 'https://api.github.com';
  const timeoutMs = options.timeoutMs ?? 15_000;
  const [owner = '', name = ''] = options.repo.split('/');

  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${options.token}`,
    'X-GitHub-Api-Version': '2022-11-28',
  };

  async function get(path: string): Promise<unknown> {
    const response = await fetchFn(`${api}${path}`, {
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (response.status === 404) return null;
    if (!response.ok) throw new Error(`GET ${path} answered ${response.status}`);

    return response.json();
  }

  return {
    async pullForCommit(sha) {
      const pulls = (await get(`/repos/${options.repo}/commits/${sha}/pulls`)) as Array<{
        number: number;
        merged_at: string | null;
      }> | null;

      return pulls?.find((pull) => pull.merged_at !== null)?.number ?? null;
    },

    async closingIssues(pr) {
      const query =
        'query($owner:String!,$name:String!,$pr:Int!){repository(owner:$owner,name:$name){pullRequest(number:$pr){closingIssuesReferences(first:50){nodes{number}}}}}';

      const response = await fetchFn(`${api}/graphql`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ query, variables: { owner, name, pr } }),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) throw new Error(`GraphQL answered ${response.status}`);

      const result = (await response.json()) as {
        data?: {
          repository?: {
            pullRequest?: { closingIssuesReferences?: { nodes?: Array<{ number: number }> } };
          };
        };
      };

      const nodes = result.data?.repository?.pullRequest?.closingIssuesReferences?.nodes ?? [];

      return nodes.map((node) => node.number).sort((a, b) => a - b);
    },

    async releaseDate(tag) {
      const release = (await get(
        `/repos/${options.repo}/releases/tags/${encodeURIComponent(tag)}`,
      )) as { published_at: string | null } | null;

      return release?.published_at ?? null;
    },
  };
}
