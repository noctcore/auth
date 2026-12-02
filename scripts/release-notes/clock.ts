/**
 * The one place the release notes read the clock: the date a version is
 * recorded under, as the calendar day in UTC, so a run near midnight dates the
 * same on every machine.
 */
export function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}
