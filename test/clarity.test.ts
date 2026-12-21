import assert from 'node:assert/strict';
import test from 'node:test';
import { runClarityScan } from '../src/clarity-core.ts';
import { applyQuickToneFixes, runTellScan } from '../src/vale-runner.ts';

test('WordyPhrases and StackedHedging detect and fix wordy prose cleanly in one pass', () => {
  const sample =
    'Due to the fact that the parser has the ability to skip checks, it was observed that attackers could potentially bypass validation prior to login.';
  const tells = runTellScan(sample);

  assert.ok(tells.some((t) => t.rule === 'ai-tells.WordyPhrases' && t.match.toLowerCase() === 'due to the fact that'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.WordyPhrases' && t.match.toLowerCase() === 'has the ability to'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.WordyPhrases' && t.match.toLowerCase() === 'prior to'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.StackedHedging' && t.match.toLowerCase() === 'it was observed that'));
  assert.ok(tells.some((t) => t.rule === 'ai-tells.StackedHedging' && t.match.toLowerCase() === 'could potentially'));

  const fixed = applyQuickToneFixes(sample, tells, []);
  assert.equal(runTellScan(fixed.text).length, 0, `Remaining tells: ${JSON.stringify(runTellScan(fixed.text))}`);
  assert.ok(fixed.text.includes('Because the parser can skip checks,'));
  assert.ok(fixed.text.includes('attackers could bypass validation before login.'));
});

test('runClarityScan flags run-on sentences and provides split hints', () => {
  const runOn =
    'When the gateway receives an incoming request from an external client without a valid session token, it forwards the payload directly to the internal billing worker service, which then processes the record without verifying tenant ownership, thereby exposing private customer invoices to unauthorized callers.';
  const report = runClarityScan(runOn);
  const issue = report.issues.find((i) => i.rule === 'clarity.RunOnSentence');
  assert.ok(issue, 'Expected clarity.RunOnSentence');
  assert.ok(issue.hint?.includes(', which'));
  assert.equal(report.metrics.longestSentenceWords >= 38, true);

  const concise = 'The gateway rejects unauthenticated requests with HTTP 401 before calling the billing worker.';
  assert.equal(runClarityScan(concise).issues.length, 0);
});

test('runClarityScan flags dense paragraphs and ignores bulleted lists', () => {
  const dense = Array.from(
    { length: 7 },
    (_, i) => `Step ${i + 1} inspects the incoming header value before routing traffic to the target worker node in staging.`,
  ).join(' ');
  const denseReport = runClarityScan(dense);
  assert.ok(denseReport.issues.some((i) => i.rule === 'clarity.DenseParagraph'));

  const bullets = Array.from(
    { length: 8 },
    (_, i) => `- Check item ${i + 1} returns the expected status code from staging.`,
  ).join('\n');
  assert.equal(runClarityScan(bullets).issues.length, 0);
});

test('runClarityScan flags abstract fog and skips normal technical nouns', () => {
  const ofChain = 'We need to confirm the activation of the resolution of the delegation of the handler.';
  assert.ok(runClarityScan(ofChain).issues.some((i) => i.rule === 'clarity.AbstractFog'));

  const nomPileup = 'The team will perform a modernization, consolidation, and standardization of the pipeline.';
  assert.ok(runClarityScan(nomPileup).issues.some((i) => i.rule === 'clarity.AbstractFog'));

  const cleanTech = 'The server verifies authentication, authorization, and configuration on startup.';
  assert.equal(runClarityScan(cleanTech).issues.length, 0);
});

test('runClarityScan flags redundant adjacent sentences and ignores contrast pairs', () => {
  const echo =
    'This flaw lets attackers read private customer invoice records across tenant accounts. ' +
    'Unauthorized attackers can read private customer invoice records from other tenant accounts.';
  const echoReport = runClarityScan(echo);
  const issue = echoReport.issues.find((i) => i.rule === 'clarity.RedundantEcho');
  assert.ok(issue, 'Expected clarity.RedundantEcho');
  assert.equal(issue.canCut, true);

  const contrast =
    'Staging returned HTTP 200 for the invoice endpoint during manual replay. ' +
    'However, production blocked the same invoice endpoint with HTTP 403.';
  assert.equal(
    runClarityScan(contrast).issues.some((i) => i.rule === 'clarity.RedundantEcho'),
    false,
  );
});

test('runClarityScan computes accurate clarity metrics', () => {
  const text = 'Short sentence one here. This second sentence has exactly seven words.';
  const report = runClarityScan(text);
  assert.equal(report.metrics.sentenceCount, 2);
  assert.equal(report.metrics.longestSentenceWords, 7);
  assert.equal(report.metrics.longestSentenceText, 'This second sentence has exactly seven words.');
  assert.ok(report.metrics.readingTimeSeconds >= 5);
});
