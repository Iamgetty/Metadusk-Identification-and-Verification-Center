import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiDelegatedAuthorityConformanceHarness } from '../conformance/trademate-customer-identity-harness.mjs';

test('TradeMate harness refuses non-test and unauthorized execution before opening connections', async () => {
  const original = {
    nodeEnv: process.env.NODE_ENV,
    execution: process.env.DII_CONFORMANCE_EXECUTION_APPROVED,
    writes: process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES,
  };
  try {
    process.env.NODE_ENV = 'production';
    process.env.DII_CONFORMANCE_EXECUTION_APPROVED = 'false';
    process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = 'false';
    await assert.rejects(
      createDiiDelegatedAuthorityConformanceHarness({
        tenantId: 'mdi-conformance-unit',
        config: {
          adminDatabaseUrl: 'postgres://postgres:unused@127.0.0.1:5432/trademate_test',
          appDatabaseUrl: 'postgres://trademate_app:unused@127.0.0.1:5432/trademate_test',
          identityDatabaseUrl: 'postgres://trademate_identity_login:unused@127.0.0.1:5432/trademate_test',
        },
      }),
      /restricted to explicitly approved local test execution/,
    );
  } finally {
    for (const [key, value] of [
      ['NODE_ENV', original.nodeEnv],
      ['DII_CONFORMANCE_EXECUTION_APPROVED', original.execution],
      ['IDENTITY_ALLOW_CONFORMANCE_WRITES', original.writes],
    ]) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('TradeMate harness rejects unsupported configuration before connecting', async () => {
  const original = {
    nodeEnv: process.env.NODE_ENV,
    execution: process.env.DII_CONFORMANCE_EXECUTION_APPROVED,
    writes: process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES,
  };
  try {
    process.env.NODE_ENV = 'test';
    process.env.DII_CONFORMANCE_EXECUTION_APPROVED = 'true';
    process.env.IDENTITY_ALLOW_CONFORMANCE_WRITES = 'true';
    await assert.rejects(
      createDiiDelegatedAuthorityConformanceHarness({
        tenantId: 'mdi-conformance-unit',
        config: {
          adminDatabaseUrl: 'postgres://postgres:unused@db.example.com:5432/trademate_test',
          appDatabaseUrl: 'postgres://trademate_app:unused@db.example.com:5432/trademate_test',
          identityDatabaseUrl: 'postgres://trademate_identity_login:unused@db.example.com:5432/trademate_test',
        },
      }),
      /local test database and least-privilege role/,
    );
  } finally {
    for (const [key, value] of [
      ['NODE_ENV', original.nodeEnv],
      ['DII_CONFORMANCE_EXECUTION_APPROVED', original.execution],
      ['IDENTITY_ALLOW_CONFORMANCE_WRITES', original.writes],
    ]) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});
