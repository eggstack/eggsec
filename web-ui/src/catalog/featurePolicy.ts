import type { OperationPage } from "./operations";

/** Cargo features that must not appear in the default web GUI (lab / attack surfaces). */
export const WEB_UI_HIDDEN_COMPILE_FEATURES = new Set([
  "wireless-advanced",
  "stress-testing",
  "mobile-dynamic",
  "db-pentest",
  "web-proxy",
  "evasion",
  "postex",
  "c2",
  "insecure-tls",
  "wireless-deauth",
]);

/** Stable operation ids omitted from navigation entirely. */
export const WEB_UI_HIDDEN_OPERATION_IDS = new Set([
  "stress",
  "db_pentest",
  "intercept",
]);

export function isOperationNavVisible(op: OperationPage): boolean {
  if (WEB_UI_HIDDEN_OPERATION_IDS.has(op.id)) return false;
  if (op.compileFeature && WEB_UI_HIDDEN_COMPILE_FEATURES.has(op.compileFeature)) {
    return false;
  }
  return true;
}