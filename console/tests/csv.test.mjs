// Regression test for the CSV export cell (SEC round): a value that looks like
// a spreadsheet formula must stay plain text. Run with `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { csvCell } from "../src/csv.ts";

test("plain values pass through unchanged", () => {
  assert.equal(csvCell("hello"), "hello");
  assert.equal(csvCell(42), "42");
  assert.equal(csvCell(null), "");
});

test("formula-looking values are kept as text", () => {
  assert.equal(csvCell("=HYPERLINK(\"http://evil\")"), `"'=HYPERLINK(""http://evil"")"`);
  assert.equal(csvCell("+1+1"), "'+1+1");
  assert.equal(csvCell("-2+3"), "'-2+3");
  assert.equal(csvCell("@SUM(A1)"), "'@SUM(A1)");
  assert.equal(csvCell("\t=cmd|calc"), "'\t=cmd|calc");
});

test("quoting still works", () => {
  assert.equal(csvCell("a,b"), '"a,b"');
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(csvCell("line1\nline2"), '"line1\nline2"');
});
