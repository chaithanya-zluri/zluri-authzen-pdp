import { EvaluationRequest, EvaluationResponse } from "../models/authzen-types";
import { PolicyCondition } from "../models/zluri-types";
import { resolveUser, resolveSubjectEmail } from "../utils/identity-resolver";
import { getApplication, getCertification, getLicense } from "../data/iga-data";

/**
 * Evaluates IGA-specific policy conditions:
 * - department_match: user's department aligns with app's allowed departments
 * - certification_current: user has a current (non-expired) certification for the resource
 * - inactivity_check: checks if a user/license is inactive beyond threshold
 * - license_available: checks if license seats are available
 */
export function evaluateIGACondition(
  condition: PolicyCondition,
  subjectEmail: string,
  request: EvaluationRequest
): boolean {
  switch (condition.type) {
    case "department_match":
      return checkDepartmentMatch(subjectEmail, request);
    case "certification_current":
      return checkCertification(subjectEmail, request);
    case "inactivity_check":
      return checkInactivity(request);
    case "license_available":
      return checkLicenseAvailability(request);
    default:
      return false;
  }
}

/**
 * Evaluates IGA-specific actions and returns enriched responses
 * with context (reason, recommendation, savings).
 */
export function evaluateIGAAction(request: EvaluationRequest): EvaluationResponse | null {
  switch (request.action.name) {
    case "should_retain_access":
      return evaluateRetainAccess(request);
    case "should_provision":
      return evaluateProvisioning(request);
    case "should_reclaim_license":
      return evaluateReclaimLicense(request);
    default:
      return null;
  }
}

function checkDepartmentMatch(subjectEmail: string, request: EvaluationRequest): boolean {
  const user = resolveUser(request.subject);
  if (!user?.department) return false;

  const app = getApplication(request.resource.id);
  if (!app) return true; // If app not found in IGA data, allow (for Todo compat)

  return app.departments.includes(user.department);
}

function checkCertification(subjectEmail: string, request: EvaluationRequest): boolean {
  const cert = getCertification(subjectEmail, request.resource.id);
  if (!cert) return false;

  if (cert.status !== "certified") return false;

  if (cert.expiresAt) {
    return new Date(cert.expiresAt) > new Date();
  }

  return true;
}

function checkInactivity(request: EvaluationRequest): boolean {
  const lastActive = request.resource.properties?.last_active;
  if (!lastActive) return false;

  const thresholdDays = request.context?.inactivity_threshold_days || 90;
  const lastActiveDate = new Date(lastActive);
  const daysSinceActive = Math.floor(
    (Date.now() - lastActiveDate.getTime()) / (1000 * 60 * 60 * 24)
  );

  return daysSinceActive > thresholdDays;
}

function checkLicenseAvailability(request: EvaluationRequest): boolean {
  const license = getLicense(request.resource.id);
  if (!license) return true;
  return license.usedSeats < license.totalSeats;
}

function evaluateRetainAccess(request: EvaluationRequest): EvaluationResponse {
  const lastUsed = request.resource.properties?.last_used;
  if (!lastUsed) {
    return {
      decision: false,
      context: {
        reason: "No usage data available",
        recommendation: "revoke",
        risk_score: "high",
      },
    };
  }

  const daysSinceUse = Math.floor(
    (Date.now() - new Date(lastUsed).getTime()) / (1000 * 60 * 60 * 24)
  );

  if (daysSinceUse <= 90) {
    return {
      decision: true,
      context: {
        reason: `Used ${daysSinceUse} days ago (within 90-day threshold)`,
        recommendation: "certify",
        risk_score: "low",
      },
    };
  }

  return {
    decision: false,
    context: {
      reason: `Inactive for ${daysSinceUse} days (exceeds 90-day threshold)`,
      recommendation: "revoke",
      risk_score: "high",
    },
  };
}

function evaluateProvisioning(request: EvaluationRequest): EvaluationResponse {
  const user = resolveUser(request.subject);
  const app = getApplication(request.resource.id);

  if (!user) {
    return {
      decision: false,
      context: { reason: "Unknown user" },
    };
  }

  if (app && app.autoProvision && user.department && app.departments.includes(user.department)) {
    return {
      decision: true,
      context: {
        reason: `Department '${user.department}' policy auto-approves access to ${request.resource.id}`,
        provisioning_method: "automatic",
      },
    };
  }

  if (app && user.department && !app.departments.includes(user.department)) {
    return {
      decision: false,
      context: {
        reason: `Department '${user.department}' is not authorized for ${request.resource.id}`,
        provisioning_method: "requires_approval",
      },
    };
  }

  return {
    decision: true,
    context: {
      reason: "Default provisioning policy: allow with approval",
      provisioning_method: "manual_approval",
    },
  };
}

function evaluateReclaimLicense(request: EvaluationRequest): EvaluationResponse {
  const lastActive = request.resource.properties?.last_active;
  const utilization = request.resource.properties?.utilization_percent;
  const costPerSeat = request.resource.properties?.cost_per_seat;
  const thresholdDays = request.context?.inactivity_threshold_days || 90;

  if (!lastActive) {
    return {
      decision: true,
      context: {
        reason: "No activity data — recommend reclamation",
        recommendation: "reclaim_and_notify",
      },
    };
  }

  const daysSinceActive = Math.floor(
    (Date.now() - new Date(lastActive).getTime()) / (1000 * 60 * 60 * 24)
  );

  if (daysSinceActive > thresholdDays || (utilization !== undefined && utilization < 20)) {
    return {
      decision: true,
      context: {
        reason: `Inactive for ${daysSinceActive} days, utilization at ${utilization ?? "unknown"}%`,
        recommendation: "reclaim_and_notify",
        potential_savings: costPerSeat ? `$${costPerSeat}/month` : undefined,
      },
    };
  }

  return {
    decision: false,
    context: {
      reason: `User active (${daysSinceActive} days ago), utilization ${utilization ?? "unknown"}%`,
      recommendation: "retain",
    },
  };
}
