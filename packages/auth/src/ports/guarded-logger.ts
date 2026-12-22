/**
 * The app's logger, made unable to throw into a flow.
 *
 * The package logs from places where nothing is left to catch a throw: the
 * `catch` around the audit sink, whose promise a flow may await only later, the
 * failure handler of a background task, a timer. A logger that threw there
 * (a transport that is closed, a context it cannot serialise) turned a failure
 * that was already handled into an unhandled rejection, which ends a Node
 * process by default. Every line goes through this wrapper instead. A logger
 * that fails is ignored: it is the last place to report to. A logger without a
 * `warn` (plain JavaScript can leave it out) gets its warnings through `error`,
 * so none is lost.
 */
import type { Logger } from './logger';
import { guardedCall } from '../shared/guarded-call';

export function guardedLogger(logger: Pick<Logger, 'error'> & Partial<Logger>): Logger {
  const ignore = () => undefined;

  // The arguments as they came: a logger that prints them all would show an
  // `undefined` context on every line logged without one.
  return {
    warn: (...line) =>
      guardedCall(() => (logger.warn ? logger.warn(...line) : logger.error(...line)), ignore),
    error: (...line) => guardedCall(() => logger.error(...line), ignore),
  };
}
