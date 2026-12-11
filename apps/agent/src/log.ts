export type LogLevel = "debug" | "info" | "warn" | "error";

const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export type LogFields = Record<string, unknown>;

export interface Logger {
  debug(msg: string, fields?: LogFields): void;
  info(msg: string, fields?: LogFields): void;
  warn(msg: string, fields?: LogFields): void;
  error(msg: string, fields?: LogFields): void;
  child(fields: LogFields): Logger;
}

export type LogSink = (line: string) => void;

/**
 * Structured JSON-lines logger. Callers must never pass secrets (tokens, secret keys, content
 * keys); fields named like secrets are redacted as a second line of defence.
 */
export function createLogger(
  level: LogLevel = "info",
  sink: LogSink = (l) => process.stdout.write(`${l}\n`),
  base: LogFields = {},
): Logger {
  const emit = (lvl: LogLevel, msg: string, fields?: LogFields): void => {
    if (ORDER[lvl] < ORDER[level]) return;
    const rec: LogFields = { t: new Date().toISOString(), level: lvl, msg, ...base };
    for (const [k, v] of Object.entries(fields ?? {})) {
      rec[k] = /secret|token|password|privatekey|authorization/i.test(k) ? "[redacted]" : v;
    }
    try {
      sink(JSON.stringify(rec));
    } catch {
      /* logging must never throw */
    }
  };
  return {
    debug: (m, f) => emit("debug", m, f),
    info: (m, f) => emit("info", m, f),
    warn: (m, f) => emit("warn", m, f),
    error: (m, f) => emit("error", m, f),
    child: (f) => createLogger(level, sink, { ...base, ...f }),
  };
}

export const silentLogger: Logger = createLogger("error", () => undefined);
