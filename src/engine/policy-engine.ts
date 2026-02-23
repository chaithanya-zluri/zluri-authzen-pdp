import {
  EvaluationRequest,
  EvaluationResponse,
} from "../models/authzen-types";
import { ZluriAccessPolicy, PolicyCondition } from "../models/zluri-types";
import { ALL_POLICIES } from "../data/policies";
import { resolveRoles } from "./role-resolver";
import { isOwner } from "./ownership-evaluator";
import { resolveSubjectEmail } from "../utils/identity-resolver";
import { evaluateIGACondition, evaluateIGAAction } from "./iga-policy-evaluator";
import { evaluateSecurityCondition } from "./security-domain-evaluator";

// IGA-specific actions that have their own dedicated evaluator with enriched responses
const IGA_ACTIONS = ["should_retain_access", "should_provision", "should_reclaim_license"];

/**
 * Core policy engine. Evaluates an AuthZEN request against Zluri's
 * access policies and returns a permit/deny decision.
 */
export function evaluate(request: EvaluationRequest): EvaluationResponse {
  // IGA-specific actions get dedicated evaluation with enriched context
  if (IGA_ACTIONS.includes(request.action.name)) {
    const igaResult = evaluateIGAAction(request);
    if (igaResult) return igaResult;
  }

  const subjectEmail = resolveSubjectEmail(request.subject);
  if (!subjectEmail) {
    return { decision: false };
  }

  const roles = resolveRoles(request.subject);
  if (roles.length === 0) {
    return { decision: false };
  }

  // Find all policies that match this action
  const applicablePolicies = ALL_POLICIES.filter(
    (p) => p.action === request.action.name
  );

  // Evaluate each policy — first match wins (permit)
  for (const policy of applicablePolicies) {
    const result = evaluatePolicy(policy, subjectEmail, roles, request);
    if (result.decision) {
      return result;
    }
  }

  // Default deny
  return { decision: false };
}

function evaluatePolicy(
  policy: ZluriAccessPolicy,
  subjectEmail: string,
  roles: string[],
  request: EvaluationRequest
): EvaluationResponse {
  // Check if the subject has any of the allowed roles
  const hasRequiredRole = policy.allowedRoles.some((r) => roles.includes(r));
  if (!hasRequiredRole) {
    return { decision: false };
  }

  // Check additional conditions (if any)
  if (policy.conditions && policy.conditions.length > 0) {
    for (const condition of policy.conditions) {
      if (!evaluateCondition(condition, subjectEmail, request)) {
        return { decision: false };
      }
    }
  }

  // All checks passed — build response
  return buildPermitResponse(policy, request);
}

function evaluateCondition(
  condition: PolicyCondition,
  subjectEmail: string,
  request: EvaluationRequest
): boolean {
  switch (condition.type) {
    case "ownership":
      return isOwner(subjectEmail, request.resource);

    // IGA conditions
    case "department_match":
    case "certification_current":
    case "license_available":
    case "inactivity_check":
      return evaluateIGACondition(condition, subjectEmail, request);

    // PAM / ISPM / ITDR conditions
    case "vault_check":
    case "privilege_scope":
    case "standing_privilege":
    case "over_provisioning":
    case "dormancy_check":
    case "department_boundary":
    case "threat_indicator":
    case "baseline_comparison":
      return evaluateSecurityCondition(condition, subjectEmail, request);

    default:
      return false;
  }
}

function buildPermitResponse(
  policy: ZluriAccessPolicy,
  request: EvaluationRequest
): EvaluationResponse {
  // For standard Todo actions, return minimal response (test harness only checks decision)
  const todoActions = [
    "can_read_user",
    "can_read_todos",
    "can_create_todo",
    "can_update_todo",
    "can_delete_todo",
  ];

  if (todoActions.includes(request.action.name)) {
    return { decision: true };
  }

  // For IGA actions, return enriched context
  return {
    decision: true,
    context: {
      policy_id: policy.id,
      policy_name: policy.name,
    },
  };
}
