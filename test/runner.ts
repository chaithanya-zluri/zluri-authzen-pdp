/**
 * Test runner for the Zluri AuthZEN PDP.
 * Validates the PDP against the interop test decisions.
 *
 * Usage: npx ts-node test/runner.ts [<pdp-url>] [<format>]
 *   pdp-url: defaults to http://localhost:8080
 *   format:  "console" (default) or "markdown"
 */

import * as fs from "fs";
import * as path from "path";

const pdpUrl = process.argv[2] || "http://localhost:8080";
const format = process.argv[3] || "console";

interface TestCase {
  name: string;
  request: any;
  expected: any;
}

interface TestResult {
  name: string;
  passed: boolean;
  expected: any;
  actual: any;
}

async function postJSON(url: string, body: any): Promise<any> {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return resp.json();
}

async function runEvaluationTests(tests: TestCase[]): Promise<TestResult[]> {
  const results: TestResult[] = [];

  for (const test of tests) {
    try {
      const actual = await postJSON(`${pdpUrl}/access/v1/evaluation`, test.request);
      const passed = actual.decision === test.expected.decision;
      results.push({
        name: test.name,
        passed,
        expected: test.expected,
        actual,
      });
    } catch (err: any) {
      results.push({
        name: test.name,
        passed: false,
        expected: test.expected,
        actual: { error: err.message },
      });
    }
  }

  return results;
}

async function runEvaluationsTests(tests: TestCase[]): Promise<TestResult[]> {
  const results: TestResult[] = [];

  for (const test of tests) {
    try {
      const actual = await postJSON(`${pdpUrl}/access/v1/evaluations`, test.request);
      const expectedStr = JSON.stringify(test.expected.evaluations.map((e: any) => ({ decision: e.decision })));
      const actualStr = JSON.stringify(actual.evaluations.map((e: any) => ({ decision: e.decision })));
      const passed = expectedStr === actualStr;
      results.push({
        name: test.name,
        passed,
        expected: test.expected,
        actual,
      });
    } catch (err: any) {
      results.push({
        name: test.name,
        passed: false,
        expected: test.expected,
        actual: { error: err.message },
      });
    }
  }

  return results;
}

function printConsole(results: TestResult[], section: string): void {
  console.log(`\n=== ${section} ===`);
  let passed = 0;
  let failed = 0;

  for (const r of results) {
    if (r.passed) {
      console.log(`  \x1b[32mPASS\x1b[0m ${r.name}`);
      passed++;
    } else {
      console.log(`  \x1b[31mFAIL\x1b[0m ${r.name}`);
      console.log(`    Expected: ${JSON.stringify(r.expected)}`);
      console.log(`    Actual:   ${JSON.stringify(r.actual)}`);
      failed++;
    }
  }

  console.log(`\n  ${passed} passed, ${failed} failed, ${results.length} total`);
}

function printMarkdown(results: TestResult[], section: string): void {
  console.log(`\n## ${section}\n`);
  console.log("| Test | Result |");
  console.log("|------|--------|");

  for (const r of results) {
    console.log(`| ${r.name} | ${r.passed ? "PASS" : "FAIL"} |`);
  }

  const passed = results.filter((r) => r.passed).length;
  console.log(`\n**${passed}/${results.length} passed**`);
}

async function main(): Promise<void> {
  console.log(`Testing PDP at: ${pdpUrl}`);
  console.log(`Output format: ${format}\n`);

  const decisionsPath = path.join(__dirname, "decisions-authorization-api-1_0-02.json");
  const decisions = JSON.parse(fs.readFileSync(decisionsPath, "utf-8"));

  // Run single evaluation tests
  const evalResults = await runEvaluationTests(decisions.evaluation);

  // Run batch evaluation tests
  const batchResults = await runEvaluationsTests(decisions.evaluations);

  // Output results
  const printer = format === "markdown" ? printMarkdown : printConsole;
  printer(evalResults, "Single Evaluations (POST /access/v1/evaluation)");
  printer(batchResults, "Batch Evaluations (POST /access/v1/evaluations)");

  // Summary
  const allResults = [...evalResults, ...batchResults];
  const totalPassed = allResults.filter((r) => r.passed).length;
  const totalFailed = allResults.filter((r) => !r.passed).length;

  console.log(`\n${"=".repeat(50)}`);
  console.log(`TOTAL: ${totalPassed} passed, ${totalFailed} failed, ${allResults.length} total`);

  if (totalFailed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Test runner error:", err);
  process.exit(1);
});
