import assert from "node:assert/strict";
import test from "node:test";
import { parseAlerts } from "../src/mitre_attribution/static/parse.mjs";

test("JSON objects and arrays preserve nested fields and order", () => {
  const alerts = [{ nested: [{ message: "}{ inside a string" }] }, { count: 2 }];
  for (const format of ["auto", "json"]) {
    assert.deepEqual(parseAlerts(JSON.stringify(alerts[0]), format), [alerts[0]]);
    assert.deepEqual(parseAlerts(JSON.stringify(alerts), format), alerts);
  }
});

test("auto accepts JSON lines and adjacent formatted objects", () => {
  const alerts = [{ message: "a" }, { message: "b" }];
  const lines = '{"message":"a"}\r\n\r\n{"message":"b"}\n';
  assert.deepEqual(parseAlerts(lines), alerts);
  assert.deepEqual(parseAlerts(lines, "jsonl"), alerts);
  assert.deepEqual(parseAlerts('{\n "message": "a"\n}\n{\n "message": "b"\n}'), alerts);
  assert.throws(() => parseAlerts(lines, "json"), /Invalid JSON/);
});

test("multi-line logs stay together unless explicitly split", () => {
  const source = "[ERROR] Failed sign-in\r\n\r\n  at service";
  assert.deepEqual(parseAlerts(source), [{ message: source }]);
  assert.deepEqual(parseAlerts(source, "lines"), [
    { message: "[ERROR] Failed sign-in" },
    { message: "  at service" },
  ]);
  assert.deepEqual(parseAlerts('{"id":1}', "text"), [{ message: '{"id":1}' }]);
});

test("empty batches and non-object records cannot reach attribution", () => {
  assert.throws(() => parseAlerts("  \t\n"), /at least one/);
  assert.throws(() => parseAlerts("[]"), /at least one/);
  assert.throws(() => parseAlerts("[{},null]"), /Alert 2/);
  assert.throws(() => parseAlerts("{}\n[]", "jsonl"), /Line 2/);
});

test("large event IDs are preserved or rejected instead of silently rounded", () => {
  const alert = '{"event_id":9223372036854775807}';
  if (JSON.rawJSON) {
    assert.equal(JSON.stringify(parseAlerts(alert)[0]), alert);
  } else {
    assert.throws(() => parseAlerts(alert), /large integers/);
  }
  assert.throws(() => parseAlerts('{"id":1e999}'), /out of range/);
  assert.throws(() => parseAlerts("[9223372036854775807]"));
});

test("malformed JSON reports a location without disclosing data", () => {
  for (const bad of ['{"secret":', '[{"secret":}]', "{}\n{broken"]) {
    assert.throws(() => parseAlerts(bad), /Invalid JSON/);
  }
  assert.throws(
    () => parseAlerts('{}\n\n{"secret": broken}', "jsonl"),
    (error) => error.message.includes("line 3") && !error.message.includes("secret"),
  );
});
