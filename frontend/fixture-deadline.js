"use strict";

const FIXTURE_DEADLINE_MS = 10_000;

class FixtureTimeoutError extends Error {
  constructor() {
    super("The local fixture request timed out. Try again.");
  }
}

async function withFixtureDeadline(operation) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FIXTURE_DEADLINE_MS);
  try {
    return await operation(controller.signal);
  } catch (error) {
    if (controller.signal.aborted) {
      throw new FixtureTimeoutError();
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}
