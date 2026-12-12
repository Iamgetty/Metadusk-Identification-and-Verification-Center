import test from 'node:test';
import assert from 'node:assert/strict';
import { assertStagingLaunchPolicy } from './staging-server.js';

test('MTS staging entrypoint requires staging environment and explicit approval', () => {
  assert.doesNotThrow(() => assertStagingLaunchPolicy({
    NODE_ENV: 'staging',
    METADUSK_VERIFICATION_STAGING_APPROVED: 'true',
  }));
  assert.throws(() => assertStagingLaunchPolicy({
    NODE_ENV: 'production',
    METADUSK_VERIFICATION_STAGING_APPROVED: 'true',
  }), /NODE_ENV=staging/);
  assert.throws(() => assertStagingLaunchPolicy({
    NODE_ENV: 'staging',
    METADUSK_VERIFICATION_STAGING_APPROVED: 'false',
  }), /STAGING_APPROVED=true/);
});

test('MTS staging entrypoint rejects production Smile ID credentials', () => {
  assert.throws(() => assertStagingLaunchPolicy({
    NODE_ENV: 'staging',
    METADUSK_VERIFICATION_STAGING_APPROVED: 'true',
    SMILE_ID_ENVIRONMENT: 'production',
  }), /sandbox Smile ID credentials only/);
});

import { createMtsShutdown } from './shutdown.js';
import type { Server } from 'node:http';

test('MTS shutdown aborts work, closes once and clears key buffers once', () => {
  const key = Buffer.alloc(32, 7);
  const controller = new AbortController();
  let closeCalls = 0;
  let exitCalls = 0;
  let finishClose: (() => void) | undefined;
  const fakeServer = {
    close(callback?: (error?: Error) => void) {
      closeCalls += 1;
      finishClose = () => callback?.();
    },
  } as unknown as Pick<Server, 'close'>;
  const shutdown = createMtsShutdown(fakeServer, [key, key], () => { exitCalls += 1; }, controller, 1_000);
  shutdown();
  shutdown();
  assert.equal(controller.signal.aborted, true);
  assert.equal(closeCalls, 1);
  assert.equal(exitCalls, 0);
  finishClose?.();
  assert.equal(exitCalls, 1);
  assert.deepEqual([...key], Array(32).fill(0));
  shutdown();
  assert.equal(exitCalls, 1);
});

test('MTS shutdown has a bounded drain when server close does not complete', async () => {
  const key = Buffer.alloc(32, 9);
  const controller = new AbortController();
  let exitCode: number | undefined;
  const fakeServer = { close() {} } as unknown as Pick<Server, 'close'>;
  const shutdown = createMtsShutdown(fakeServer, [key], code => { exitCode = code; }, controller, 5);
  shutdown();
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(exitCode, 0);
  assert.deepEqual([...key], Array(32).fill(0));
});

test('MTS shutdown rejects invalid drain timeouts', () => {
  const fakeServer = { close() {} } as unknown as Pick<Server, 'close'>;
  assert.throws(() => createMtsShutdown(fakeServer, [], () => {}, new AbortController(), 0), /drain timeout/);
  assert.throws(() => createMtsShutdown(fakeServer, [], () => {}, new AbortController(), 30_001), /drain timeout/);
});
