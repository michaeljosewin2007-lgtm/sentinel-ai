/** Names, colours and icons for the values the gateway uses. */
import { Ban, CircleCheck, type LucideIcon, TriangleAlert, UserRoundCheck } from "lucide-react";
import type { Decision, EventKind, Label, Level } from "./types";

export const DECISIONS: Decision[] = ["ALLOW", "ALLOW_WITH_WARNING", "REQUIRE_REVIEW", "BLOCK"];
export const DECISION: Record<Decision, { name: string; color: string; icon: LucideIcon }> = {
  ALLOW: { name: "Allowed", color: "var(--color-allow)", icon: CircleCheck },
  ALLOW_WITH_WARNING: { name: "Allowed with warning", color: "var(--color-warn)", icon: TriangleAlert },
  REQUIRE_REVIEW: { name: "Needs review", color: "var(--color-review)", icon: UserRoundCheck },
  BLOCK: { name: "Blocked", color: "var(--color-block)", icon: Ban },
};

export const LEVELS: Level[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
export const LEVEL: Record<Level, { name: string; color: string; steps: number }> = {
  LOW: { name: "Low", color: "var(--color-ink-3)", steps: 1 },
  MEDIUM: { name: "Medium", color: "var(--color-warn)", steps: 2 },
  HIGH: { name: "High", color: "var(--color-serious)", steps: 3 },
  CRITICAL: { name: "Critical", color: "var(--color-block)", steps: 4 },
};

/** From most to least authority. */
export const LABELS: Label[] = [
  "SYSTEM_INSTRUCTION",
  "DEVELOPER_INSTRUCTION",
  "USER_INPUT",
  "TRUSTED_INTERNAL_DATA",
  "TOOL_OUTPUT",
  "MODEL_OUTPUT",
  "UNTRUSTED_DOCUMENT",
  "UNTRUSTED_WEB_CONTENT",
];
export const LABEL: Record<Label, string> = {
  SYSTEM_INSTRUCTION: "System instruction",
  DEVELOPER_INSTRUCTION: "Developer instruction",
  USER_INPUT: "User input",
  TRUSTED_INTERNAL_DATA: "Internal data",
  TOOL_OUTPUT: "Tool output",
  MODEL_OUTPUT: "Model output",
  UNTRUSTED_DOCUMENT: "Document",
  UNTRUSTED_WEB_CONTENT: "Web content",
};

export const CATEGORY: Record<string, string> = {
  INSTRUCTION_OVERRIDE: "Instruction override",
  PERMISSION_CHANGE: "Permission change",
  CONFIDENTIAL_REQUEST: "Confidential request",
  TOOL_MANIPULATION: "Tool manipulation",
  POLICY_BYPASS: "Policy bypass",
  UNINTENDED_ACTION: "Unintended action",
  DATA_EXFILTRATION: "Data sent outside",
  BOUNDARY_SPOOFING: "Imitated system markers",
  EMBEDDED_INSTRUCTION: "Instruction inside data",
  OBFUSCATION: "Hidden or encoded text",
  TRUST_ELEVATION: "Raised trust label",
  SECRET_LEAK: "Secret",
  PII_LEAK: "Personal data",
  CONFIG_LEAK: "Private configuration",
  PROTECTED_INFO_LEAK: "Protected information",
  EXFILTRATION_LINK: "Data-carrying link",
};
export const LEAKS = ["SECRET_LEAK", "PII_LEAK", "CONFIG_LEAK", "PROTECTED_INFO_LEAK", "EXFILTRATION_LINK"];

export const LAYER: Record<string, string> = {
  PATTERN: "Wording",
  CONTEXT: "Context",
  TRUST: "Origin",
  CLASSIFIER: "Local model",
  OUTPUT: "Output scan",
  TOOL: "Tool check",
};
export const KIND: Record<EventKind, string> = {
  INSPECT: "Prompt",
  TOOL: "Tool call",
  OUTPUT: "Output",
  DOCUMENT: "Document",
  RETRIEVE: "Retrieval",
};
/** What was done to make a piece of content. */
export const OPERATION: Record<string, string> = {
  DIRECT: "Sent in directly",
  INGEST: "Document scan",
  RETRIEVE: "Search in documents",
  SUMMARIZE: "Summary",
  TRANSLATE: "Translation",
  MERGE: "Several texts joined",
  TRANSFORM: "Changed by the application",
  TOOL_RESULT: "Tool result",
  GENERATE: "Written by the model",
};
/** Parts of the risk score. */
export const FACTOR: Record<string, string> = {
  instruction_manipulation: "Signs of manipulation",
  source_trust: "Trust in the origin",
  action_sensitivity: "Sensitive tools in reach",
  data_exposure: "Private data in reach",
  tool_permission: "Tool that needs approval",
  detection_confidence: "Agreement between checks",
};
export const FILE_TYPE: Record<string, string> = { pdf: "PDF", docx: "Word", html: "Web page", markdown: "Markdown", txt: "Text" };
/** Audit actions whose own names are not clear enough. */
export const ACTION: Record<string, string> = {
  "auth.login": "Signed in",
  "auth.login_failed": "Sign-in failed",
  "auth.elevation_failed": "Password check failed",
  "auth.password_changed": "Password changed",
  "event.reviewed": "Decision reviewed",
};
export const SPLIT: Record<string, string> = {
  dev: "Development set",
  holdout: "Former holdout set",
  independent: "Former independent set",
};

const ACRONYMS = /\b(ai|api|aws|gcp|iban|id|ip|json|jwt|pem|ssh|ssn|url|us)\b/g;
/** KIND_LIKE_THIS to "Kind like this", for values without a name of their own. */
export const words = (value: string) => {
  const text = value
    .replace(/[_.]/g, " ")
    .toLowerCase()
    .replace(ACRONYMS, (w) => w.toUpperCase());
  return text.charAt(0).toUpperCase() + text.slice(1);
};
export const categoryName = (value: string) => CATEGORY[value] ?? words(value);
