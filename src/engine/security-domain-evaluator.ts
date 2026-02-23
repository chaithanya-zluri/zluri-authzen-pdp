/**
 * PAM / ISPM / ITDR domain evaluator.
 *
 * Provides condition checks and enriched context for security-domain
 * search scenarios. This complements the IGA evaluator — both are
 * called from the policy engine and search engine.
 */

import { EvaluationRequest, EvaluationResponse } from "../models/authzen-types";
import { PolicyCondition } from "../models/zluri-types";
import { resolveUser } from "../utils/identity-resolver";
import {
  getVaultEnrollment,
  getUsageData,
  getUsageDataByUser,
  getThreatIndicators,
  getActiveThreatIndicator,
  getActionBaseline,
  getApplication,
  PAM_ACTIONS,
  DESTRUCTIVE_ACTIONS,
  getAllServiceAccounts,
} from "../data/iga-data";

// ──────────────────────────────────────────────────────
// Condition evaluators (called from policy-engine.ts)
// ──────────────────────────────────────────────────────

/**
 * Evaluates PAM/ISPM/ITDR-specific conditions.
 * Returns true if the condition is satisfied.
 */
export function evaluateSecurityCondition(
  condition: PolicyCondition,
  subjectEmail: string,
  request: EvaluationRequest
): boolean {
  switch (condition.type) {
    case "vault_check":
      return checkVaultBypass(subjectEmail, request);
    case "privilege_scope":
      return checkPrivilegeScope(subjectEmail, request);
    case "standing_privilege":
      return true; // Always allows — the search enrichment reveals the risk
    case "over_provisioning":
      return true; // Always allows — the search enrichment reveals the score
    case "dormancy_check":
      return checkDormancy(subjectEmail, request);
    case "department_boundary":
      return checkDepartmentBoundary(subjectEmail, request);
    case "threat_indicator":
      return checkThreatIndicator(subjectEmail);
    case "baseline_comparison":
      return true; // Always allows — the search enrichment reveals escalation
    default:
      return false;
  }
}

/**
 * PAM: Check if user accesses application without vault brokering.
 * For the "direct_password_login" action, returns TRUE if user has
 * a non-vault enrollment (meaning they bypass the vault — risky).
 */
function checkVaultBypass(subjectEmail: string, request: EvaluationRequest): boolean {
  const enrollment = getVaultEnrollment(subjectEmail, request.resource.id);
  if (!enrollment) return true; // No enrollment record = could be direct access
  // Only permit this action if user has direct_password access (not vault-brokered)
  return enrollment.accessMethod === "direct_password";
}

/**
 * PAM: Check if user has administrative privilege scope.
 */
function checkPrivilegeScope(subjectEmail: string, request: EvaluationRequest): boolean {
  const user = resolveUser(request.subject);
  if (!user) return false;
  return user.roles.includes("admin") || user.roles.includes("evil_genius");
}

/**
 * ISPM: Check if a user's privilege on an app is dormant.
 */
function checkDormancy(subjectEmail: string, request: EvaluationRequest): boolean {
  const thresholdDays = request.context?.dormancy_threshold_days || 60;
  const usage = getUsageData(subjectEmail, request.resource.id);
  if (!usage || !usage.lastActiveDate) return true; // No data = potentially dormant

  const daysSince = Math.floor(
    (Date.now() - new Date(usage.lastActiveDate).getTime()) / (1000 * 60 * 60 * 24)
  );
  return daysSince > thresholdDays;
}

/**
 * ISPM: Check if a user violates department boundaries.
 */
function checkDepartmentBoundary(subjectEmail: string, request: EvaluationRequest): boolean {
  const user = resolveUser(request.subject);
  if (!user?.department) return false;

  const authorizedDepts = request.resource.properties?.authorized_departments;
  if (!authorizedDepts || !Array.isArray(authorizedDepts)) return true;

  // Returns true if the user's department is NOT in the authorized list (violation)
  return !authorizedDepts.includes(user.department);
}

/**
 * ITDR: Check if user has active threat indicators.
 */
function checkThreatIndicator(subjectEmail: string): boolean {
  const threat = getActiveThreatIndicator(subjectEmail);
  return threat !== undefined;
}

// ──────────────────────────────────────────────────────
// Search result enrichment functions
// These add domain-specific properties to search results
// ──────────────────────────────────────────────────────

/**
 * Enriches a subject search result with PAM context.
 * Used by: scenario 5 (Privileged Account Discovery), 8 (Vault Gap), 10 (Dormant Privilege),
 * 12 (Misconfigured Permissions), 15 (Lateral Movement), 16 (Shadow Admin)
 */
export function enrichSubjectResult(
  subjectEmail: string,
  actionName: string,
  resourceId: string,
  context?: Record<string, any>
): Record<string, any> {
  const enrichment: Record<string, any> = {};
  const user = resolveUser({ type: "user", id: subjectEmail });

  // PAM: Vault enrollment status
  const vaultEnrollment = getVaultEnrollment(subjectEmail, resourceId);
  if (vaultEnrollment) {
    enrichment.vault_brokered = vaultEnrollment.enrolled;
    enrichment.access_method = vaultEnrollment.accessMethod;
  }

  // ISPM: Usage/dormancy data
  const usage = getUsageData(subjectEmail, resourceId);
  if (usage) {
    enrichment.over_provisioning_score = usage.overProvisioningScore;
    enrichment.actions_used_last_90d = usage.actionsUsedLast90d.length;
    enrichment.total_permitted_actions = usage.totalPermittedActions;
    if (usage.lastActiveDate) {
      const daysSince = Math.floor(
        (Date.now() - new Date(usage.lastActiveDate).getTime()) / (1000 * 60 * 60 * 24)
      );
      enrichment.days_since_active = daysSince;
      enrichment.dormant = daysSince > (context?.dormancy_threshold_days || 60);
    }
  }

  // ITDR: Threat indicators
  const threats = getThreatIndicators(subjectEmail);
  if (threats.length > 0) {
    enrichment.threat_indicators = threats.map((t) => ({
      type: t.type,
      severity: t.severity,
      incident_id: t.incidentId,
    }));
  }

  // User department (for department boundary checks)
  if (user?.department) {
    enrichment.department = user.department;
  }

  // Shadow admin detection
  if (context?.expected_admin_list && Array.isArray(context.expected_admin_list)) {
    enrichment.is_expected_admin = context.expected_admin_list.includes(subjectEmail);
    if (!enrichment.is_expected_admin) {
      enrichment.shadow_admin = true;
    }
  }

  return enrichment;
}

/**
 * Enriches a resource search result for blast-radius / attack-surface analysis.
 * Used by: scenario 6 (Blast Radius), 11 (Attack Surface Mapping), 13 (Compromised Credential)
 */
export function enrichResourceResult(
  resourceId: string,
  subjectEmail: string,
  context?: Record<string, any>
): Record<string, any> {
  const enrichment: Record<string, any> = {};
  const app = getApplication(resourceId);

  if (app) {
    enrichment.name = app.name;
    enrichment.category = app.category;
    enrichment.sensitivity = app.sensitivity || "medium";
    if (app.complianceScope) {
      enrichment.compliance_scope = app.complianceScope;
    }
    if (app.environment) {
      enrichment.environment = app.environment;
    }
  }

  // ITDR: If the subject has threat indicators, add containment info
  const threats = getThreatIndicators(subjectEmail);
  if (threats.length > 0 && (context?.response_mode === "containment" || context?.analysis_type === "blast_radius")) {
    enrichment.containment_action = "session_revoke_recommended";
    enrichment.risk_level = app?.sensitivity === "critical" ? "critical" : "high";
  }

  // ISPM: Attack surface metadata
  if (context?.ispm_analysis === "attack_surface_mapping") {
    enrichment.identity_risk_contribution = app?.sensitivity === "critical" ? "high" : "medium";
    const usage = getUsageData(subjectEmail, resourceId);
    if (usage) {
      enrichment.over_provisioning_score = usage.overProvisioningScore;
    }
  }

  return enrichment;
}

/**
 * Enriches an action search result with PAM/ISPM context.
 * Used by: scenario 3 (SOD), 7 (Standing Privilege), 9 (Over-Provisioned), 14 (Privilege Escalation)
 */
export function enrichActionResult(
  actionId: string,
  subjectEmail: string,
  resourceId: string,
  context?: Record<string, any>
): Record<string, any> {
  const enrichment: Record<string, any> = {};

  // PAM: Mark destructive actions
  if (DESTRUCTIVE_ACTIONS.has(actionId)) {
    enrichment.destructive = true;
    if (context?.jit_eligible) {
      enrichment.jit_recommendation = "convert_to_jit";
    }
  }

  // ISPM: Over-provisioning — mark if action is actually used
  const usage = getUsageData(subjectEmail, resourceId);
  if (usage) {
    enrichment.used_last_90d = usage.actionsUsedLast90d.includes(actionId);
    enrichment.never_used = usage.actionsNeverUsed.includes(actionId);
  }

  // ITDR: Privilege escalation detection — check against baseline
  if (context?.baseline_actions && Array.isArray(context.baseline_actions)) {
    enrichment.in_baseline = context.baseline_actions.includes(actionId);
    if (!enrichment.in_baseline) {
      enrichment.escalation_detected = true;
    }
  } else if (context?.itdr_analysis === "privilege_escalation_detection") {
    const baseline = getActionBaseline(subjectEmail, resourceId);
    if (baseline) {
      enrichment.in_baseline = baseline.includes(actionId);
      if (!enrichment.in_baseline) {
        enrichment.escalation_detected = true;
      }
    }
  }

  // SOD check — mark conflicting action pairs
  if (context?.sod_check && context?.conflicting_action_pairs) {
    for (const pair of context.conflicting_action_pairs) {
      if (Array.isArray(pair) && pair.includes(actionId)) {
        enrichment.sod_relevant = true;
        enrichment.sod_conflict_pair = pair;
        break;
      }
    }
  }

  return enrichment;
}
