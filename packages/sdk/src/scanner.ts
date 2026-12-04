/**
 * Repository Scanner surface of the TypeScript SDK.
 *
 * This module deliberately contains no logic: it re-exports the shared engine
 * from `@peepsick/usb-scanner`, which is the same package the CLI uses. A
 * second scanning implementation inside the SDK would be a design error — the
 * SDK is a distribution surface, not an engine.
 *
 * The scanner package is an optional peer: applications that only use the
 * skill registry do not pay for it.
 */
export { scanRepository, highestSeverity } from "@peepsick/usb-scanner";

export type {
  Finding,
  ScanOptions,
  ScanProfileName,
  ScanReport,
  Severity,
} from "@peepsick/usb-scanner";
