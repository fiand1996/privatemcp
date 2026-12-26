import pino, { Logger as PinoLogger } from "pino";

const isDev = process.env.NODE_ENV !== "production";
const logLevel = process.env.LOG_LEVEL || "info";

let transportStream: pino.DestinationStream = process.stdout;
if (isDev) {
  try {
    const { default: pretty } = await import("pino-pretty");
    transportStream = pretty({
      colorize: true,
      translateTime: "HH:MM:ss.l",
      ignore: "pid,hostname,module",
      singleLine: true,
      messageFormat: (logObj: Record<string, unknown>, messageKey: string) => {
        const mod = logObj.module ? `\x1b[36m[${String(logObj.module)}]\x1b[0m ` : "";
        const msg = String(logObj[messageKey] ?? "");
        return `${mod}${msg}`;
      },
    });
  } catch {
    transportStream = process.stdout;
  }
}

export const logger: PinoLogger = pino(
  {
    level: logLevel,
    timestamp: pino.stdTimeFunctions.isoTime,
  },
  transportStream,
);

export function createScopedLogger(
  moduleName: string,
  extra?: Record<string, unknown>,
): PinoLogger {
  return logger.child({ module: moduleName, ...extra });
}
