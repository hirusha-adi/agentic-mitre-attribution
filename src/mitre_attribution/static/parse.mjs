export function readJSON(source, location = "the response") {
  try {
    // Keep 64-bit SIEM event IDs and nanosecond timestamps exact through JSON export.
    return JSON.parse(source, (_, value, context) => {
      if (typeof value !== "number") return value;
      if (!Number.isFinite(value)) throw new RangeError("Number out of range in " + location + ".");
      if (!Number.isInteger(value) || Number.isSafeInteger(value)) return value;
      if (context?.source && JSON.rawJSON) return JSON.rawJSON(context.source);
      throw new RangeError("This browser needs very large integers to be quoted as strings.");
    });
  } catch (error) {
    if (error instanceof RangeError) throw error;
    // Browser syntax errors can contain part of a sensitive alert.
    throw new Error("Invalid JSON in " + location + ". Check quotes, commas and brackets.");
  }
}

function record(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value) || JSON.isRawJSON?.(value)) {
    throw new Error(label + " must be a JSON object.");
  }
  return value;
}

function readRecord(source, label) {
  return record(readJSON(source, label.toLowerCase()), label);
}

export function parseAlerts(raw, format = "auto") {
  const source = raw.trim();
  if (!source) throw new Error("Paste at least one alert.");

  if (format === "auto") {
    if (source.startsWith("{")) {
      // A literal line break cannot occur inside a JSON string.
      const documents = source.split(/(?<=\})[ \t]*[\r\n]\s*(?=\{)/);
      return documents.map((doc, i) => readRecord(doc, "Alert " + (i + 1)));
    }
    // Bracketed log prefixes such as [ERROR] are plain text.
    const logPrefix = /^\[[A-Z][\w.:-]*\]|^\[[\w .:+/-]+\]\s*\S/.test(source);
    format = source.startsWith("[") && !logPrefix ? "json" : "text";
  }

  if (format === "text") return [{ message: raw }];
  if (format === "lines" || format === "jsonl") {
    const alerts = [];
    raw.split(/\r\n?|\n/).forEach((line, i) => {
      if (!line.trim()) return;
      alerts.push(format === "lines" ? { message: line } : readRecord(line, "Line " + (i + 1)));
    });
    return alerts;
  }
  if (format !== "json") throw new Error("Choose an input format.");
  const value = readJSON(source, "the alert input");
  const alerts = Array.isArray(value) ? value : [value];
  if (!alerts.length) throw new Error("The JSON array must contain at least one alert.");
  return alerts.map((item, i) => record(item, "Alert " + (i + 1)));
}
