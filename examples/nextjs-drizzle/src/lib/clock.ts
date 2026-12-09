// The one place the app reads the wall clock, so a test can stand in for it.
export const nowMs = (): number => Date.now();
