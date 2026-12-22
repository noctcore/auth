/**
 * The app's metrics port, made unable to throw into a flow.
 *
 * A counter is a side note. A port that throws (a client not connected yet, a
 * label it refuses) used to throw out of `emit` in the middle of a flow: in a
 * password change or reset that skipped the "password changed" mail and
 * replaced the real outcome with the metrics error, after the sessions were
 * already revoked. Inside a background timer it would have been an uncaught
 * exception. Every count goes through this wrapper instead: a throw or a
 * rejection is logged with the counter's name, and a logger that fails while
 * doing so is ignored, so nothing from either port reaches the flow.
 */
import { guardedLogger } from '../ports/guarded-logger';
import type { Logger, Metrics } from '../ports/logger';
import { describeError } from '../shared/describe-error';
import { guardedCall } from '../shared/guarded-call';

export function guardedMetrics(metrics: Metrics, logger: Logger): Metrics {
  const log = guardedLogger(logger);

  return {
    count: (name, labels) =>
      guardedCall(
        () => metrics.count(name, labels),
        (error) => log.error('Metrics port failed', { name, error: describeError(error) }),
      ),
  };
}
