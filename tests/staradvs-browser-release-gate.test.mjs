import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DENIED, BASE, checkGuestResponse } from '../scripts/staradvs_private_browser_smoke.mjs';
import { pagesReleasePublished, PAGES_RELEASE_JOB,
  protectedReleasePublished, PROTECTED_RELEASE_JOB } from '../scripts/staradvs_browser_release_gate.mjs';

const release = (conclusion, status = 'completed') => ({
  name: PAGES_RELEASE_JOB, conclusion, status,
});
const response = (...jobs) => ({ total_count: jobs.length, jobs });

test('only an actually published Pages run launches post-release browser QA', () => {
  assert.equal(pagesReleasePublished(response(
    { name: 'Verify source admission and Pages isolation', status: 'completed', conclusion: 'success' },
    { name: 'Admit current source main and check public HTTPS', status: 'completed', conclusion: 'success' },
    release('success'),
  )), true);
});

test('successful workflow with skipped release does not launch browser QA', () => {
  assert.equal(pagesReleasePublished(response(
    { name: 'Verify source admission and Pages isolation', status: 'completed', conclusion: 'success' },
    { name: 'Admit current source main and check public HTTPS', status: 'completed', conclusion: 'success' },
    release('skipped'),
  )), false);
});

test('failure, cancellation, pending, missing and ambiguous publish jobs fail closed', () => {
  for (const candidate of [release('failure'), release('cancelled'), release(null, 'in_progress')]) {
    assert.equal(pagesReleasePublished(response(candidate)), false);
  }
  assert.equal(pagesReleasePublished(response({ name: 'contracts', conclusion: 'success' })), false);
  assert.equal(pagesReleasePublished(response(release('success'), release('success'))), false);
});

test('truncated, malformed or paginated GitHub responses fail closed', () => {
  for (const payload of [null, {}, { total_count: 2, jobs: [release('success')] },
    { total_count: 101, jobs: Array(101).fill(release('success')) },
    { total_count: 1, jobs: null }, response(), { total_count: 1, jobs: [null] }]) {
    assert.equal(pagesReleasePublished(payload), false);
  }
});

test('protected browser QA follows only a real protected Pages publish', () => {
  const published = { name: PROTECTED_RELEASE_JOB, status: 'completed', conclusion: 'success' };
  assert.equal(protectedReleasePublished(response({ name: 'contracts' }, published)), true);
  for (const job of [
    { ...published, conclusion: 'skipped' },
    { ...published, conclusion: 'failure' },
    { ...published, status: 'in_progress' },
  ]) assert.equal(protectedReleasePublished(response(job)), false);
  assert.equal(protectedReleasePublished(response(published, published)), false);
  assert.equal(protectedReleasePublished({ total_count: 2, jobs: [published] }), false);
});

test('legacy public checks are offline; live QA follows only protected staging', () => {
  const legacy = readFileSync(new URL('../.github/workflows/staradvs-public-browser.yml', import.meta.url), 'utf8');
  assert.match(legacy, /node --test tests\/staradvs-public-browser.test.mjs/);
  assert.doesNotMatch(legacy, /workflow_run:|workflow_dispatch:|schedule:|\n  live:|upload-artifact|STARADVS_LIVE_BROWSER/);
  const protectedWorkflow = readFileSync(new URL('../.github/workflows/staradvs-private-browser.yml', import.meta.url), 'utf8');
  assert.match(protectedWorkflow, /workflow_run:\s*\n\s+workflows:\s*\['Star Adventures · protected ShadowOps ID Pages staging publish'\]/);
  assert.match(protectedWorkflow, /needs\.contracts\.outputs\.published == 'true'/);
  assert.match(protectedWorkflow, /github\.event\.workflow_run\.event == 'workflow_dispatch' \|\| github\.event\.workflow_run\.event == 'workflow_run'/);
  assert.match(protectedWorkflow, /github\.event\.workflow_run\.repository\.id == 1421049151/);
  assert.match(protectedWorkflow, /github\.event\.workflow_run\.head_repository\.full_name == 'evilsysadmin\/shadowops-infra'/);
  assert.match(protectedWorkflow, /schedule:\s*\n\s+- cron: '17 6 \* \* \*'/);
  assert.match(protectedWorkflow, /github\.event_name == 'schedule'/);
  assert.match(protectedWorkflow, /github\.event_name == 'push'/);
  assert.match(protectedWorkflow, /github\.event_name == 'workflow_dispatch'/);
  assert.match(protectedWorkflow, /STARADVS_PRIVATE_LIVE_BROWSER: '1'/);
  assert.doesNotMatch(protectedWorkflow, /upload-artifact|secrets\.|STARADVS_LIVE_BROWSER/);
});


test('protected guest monitor covers the root and version notes without a session', async () => {
  assert.deepEqual(DENIED, ['/', '/index.html', '/bridge', '/release.json', '/release-notes.json', '/assets/guest-probe.js']);
  const original = globalThis.fetch;
  try {
    const seen = [];
    globalThis.fetch = async (url, opts) => {
      seen.push([url, opts.method]);
      assert.equal(opts.redirect, 'manual');
      return new Response(null, { status: 401, headers: { 'cache-control': 'no-store' } });
    };
    for (const path of DENIED) {
      await checkGuestResponse(path);
      await checkGuestResponse(path, 'HEAD');
    }
    assert.deepEqual(seen, DENIED.flatMap(path => [[BASE + path, 'GET'], [BASE + path, 'HEAD']]));
    globalThis.fetch = async () => new Response(null, { status: 200, headers: { 'cache-control': 'no-store' } });
    await assert.rejects(checkGuestResponse('/release-notes.json'), /must be denied/);
    globalThis.fetch = async () => new Response(null, { status: 401, headers: { 'cache-control': 'public' } });
    await assert.rejects(checkGuestResponse('/', 'HEAD'));
  } finally {
    globalThis.fetch = original;
  }
});
