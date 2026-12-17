/**
 * The table of production checks on the "Going to production" page, as the
 * Markdown the page holds: one row per check of `PRODUCTION_CHECKS`
 * (packages/auth/src/core/production-checks.ts), each first cell carrying
 * the anchor `check-<id>` a finding's `docs` link points at. The rows live in
 * the page itself, so the link validator sees the anchors;
 * site/scripts/production-checks.test.ts fails when they differ from what
 * this builds.
 */
import {
  PRODUCTION_CHECKS,
  type ProductionCheckId,
} from '../../../../packages/auth/src/core/production-checks';
import { productionCheckLines } from './production-check-lines';

export function productionCheckTable(): string {
  const ids = Object.keys(PRODUCTION_CHECKS) as ProductionCheckId[];
  const rows = ids.map((id) => {
    const { severity, expects } = PRODUCTION_CHECKS[id];

    return `| <a id="check-${id}"></a>\`${id}\` | ${severity} | ${expects} ${productionCheckLines[id]} |`;
  });

  return ['| Check | Severity | Passes when |', '| --- | --- | --- |', ...rows].join('\n');
}
