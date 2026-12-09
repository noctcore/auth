/**
 * Version pins that the root `overrides` in package.json are meant to keep, read from bun.lock.
 * typescript-eslint depends on its sub-packages at exact versions, so a bump of one without the
 * overrides moving with it splits the lockfile; this finds that.
 */

/** Every `name@version` a bun.lock package entry resolves to (the first element of each entry). */
export function lockedPackages(lock: string): { name: string; version: string }[] {
  const found: { name: string; version: string }[] = [];

  for (const match of lock.matchAll(/^ {4}"[^"\n]+": \["(@?[^@"\n]+)@([^"\n]+)"/gm)) {
    found.push({ name: match[1] as string, version: match[2] as string });
  }

  return found;
}

/** Problems with the pinned families; an empty list means the lockfile is as intended. */
export function lockPinProblems(lock: string): string[] {
  const packages = lockedPackages(lock);
  const problems: string[] = [];

  const nodeTypes = packages.filter((entry) => entry.name === '@types/node');
  const nodeVersions = [...new Set(nodeTypes.map((entry) => entry.version))];

  if (nodeVersions.length !== 1) {
    problems.push(
      `@types/node resolves to ${nodeVersions.length} versions: ${nodeVersions.join(', ')}`,
    );
  } else if (!/^22\./.test(nodeVersions[0] as string)) {
    problems.push(`@types/node is ${nodeVersions[0]}, not 22.x`);
  }

  const eslint = packages.filter(
    (entry) => entry.name === 'typescript-eslint' || entry.name.startsWith('@typescript-eslint/'),
  );

  const eslintVersions = [...new Set(eslint.map((entry) => entry.version))];

  if (eslint.length === 0) problems.push('no typescript-eslint packages found in bun.lock');
  else if (eslintVersions.length !== 1) {
    problems.push(
      `typescript-eslint packages resolve to ${eslintVersions.length} versions: ${eslintVersions.join(', ')}`,
    );
  }

  return problems;
}
