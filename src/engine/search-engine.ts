import { SearchRequest, SearchResponse, EvaluationRequest } from "../models/authzen-types";
import { evaluate } from "./policy-engine";
import { getAllUsers } from "../data/users";
import { getResourcesByType, AVAILABLE_ACTIONS } from "../data/search-data";
import { getAllServiceAccounts, PAM_ACTIONS } from "../data/iga-data";
import {
  enrichSubjectResult,
  enrichResourceResult,
  enrichActionResult,
} from "./security-domain-evaluator";

/**
 * Search for subjects that can perform a given action on a given resource.
 *
 * Covers scenarios:
 *  1. IGA: Access Certification — Who has access to a SOX-scoped financial app?
 *  4. IGA: License Reclamation — Whose licenses should be reclaimed?
 *  5. PAM: Privileged Account Discovery — Who has admin access to GitHub?
 *  8. PAM: Vault Gap Analysis — Who bypasses the PAM vault?
 * 10. ISPM: Dormant Privileged Access — Who has admin access but never uses it?
 * 12. ISPM: Misconfigured Permission Detection — Who violates department boundaries?
 * 15. ITDR: Lateral Movement Mapping — Who else has equivalent access?
 * 16. ITDR: Shadow Admin Detection — Who has admin-level actions without being a designated admin?
 */
export function searchSubjects(request: SearchRequest): SearchResponse {
  const { action, resource, context, page } = request;
  if (!action || !resource) {
    return { results: [], page: { count: 0, total: 0 } };
  }

  const limit = page?.limit || 25;
  const offset = page?.token ? parseInt(Buffer.from(page.token, "base64").toString()) : 0;

  const allUsers = getAllUsers();
  const includeServiceAccounts = context?.include_service_accounts === true;
  const matchingSubjects: Array<{ type: string; id: string; properties?: Record<string, any> }> = [];

  // Evaluate regular users
  for (const user of allUsers) {
    const evalRequest: EvaluationRequest = {
      subject: { type: "user", id: user.email },
      action,
      resource,
      context,
    };
    const result = evaluate(evalRequest);
    if (result.decision) {
      const baseProps: Record<string, any> = { name: user.name };

      // Add enrichment from security domain evaluator
      const enrichment = enrichSubjectResult(user.email, action.name, resource.id, context);
      const properties = { ...baseProps, ...enrichment };

      matchingSubjects.push({
        type: "user",
        id: user.email,
        properties,
      });
    }
  }

  // PAM: Optionally include service accounts in subject search
  if (includeServiceAccounts) {
    const serviceAccounts = getAllServiceAccounts();
    for (const sa of serviceAccounts) {
      const hasAccess = sa.associatedApplications.includes(resource.id);
      if (hasAccess) {
        matchingSubjects.push({
          type: "service_account",
          id: sa.id,
          properties: {
            name: sa.name,
            credential_age_days: sa.credentialAgeDays,
            vault_brokered: sa.vaultBrokered,
            associated_applications: sa.associatedApplications,
          },
        });
      }
    }
  }

  const paged = matchingSubjects.slice(offset, offset + limit);
  const nextOffset = offset + limit;
  const hasMore = nextOffset < matchingSubjects.length;

  return {
    results: paged,
    page: {
      count: paged.length,
      total: matchingSubjects.length,
      next_token: hasMore ? Buffer.from(String(nextOffset)).toString("base64") : undefined,
    },
  };
}

/**
 * Search for resources that a given subject can access with a given action.
 *
 * Covers scenarios:
 *  2. IGA: Offboarding — What can a departing employee still access?
 *  6. PAM: Blast Radius Analysis — What can a compromised service account reach?
 * 11. ISPM: Identity Attack Surface Mapping — What is the blast radius of this identity?
 * 13. ITDR: Compromised Credential Response — What can this compromised user access RIGHT NOW?
 */
export function searchResources(request: SearchRequest): SearchResponse {
  const { subject, action, resource, context, page } = request;
  if (!subject || !action) {
    return { results: [], page: { count: 0, total: 0 } };
  }

  const limit = page?.limit || 25;
  const offset = page?.token ? parseInt(Buffer.from(page.token, "base64").toString()) : 0;

  const resourceType = resource?.type || "todo";
  const allResources = getResourcesByType(resourceType);
  const accessible: Array<{ type: string; id: string; properties?: Record<string, any> }> = [];

  for (const res of allResources) {
    const evalRequest: EvaluationRequest = {
      subject,
      action,
      resource: { type: res.type, id: res.id, properties: res.properties },
      context,
    };
    const result = evaluate(evalRequest);
    if (result.decision) {
      // Add enrichment from security domain evaluator
      const enrichment = enrichResourceResult(res.id, subject.id, context);
      const properties = { ...(res.properties || {}), ...enrichment };

      accessible.push({
        type: res.type,
        id: res.id,
        properties,
      });
    }
  }

  const paged = accessible.slice(offset, offset + limit);
  const nextOffset = offset + limit;
  const hasMore = nextOffset < accessible.length;

  return {
    results: paged,
    page: {
      count: paged.length,
      total: accessible.length,
      next_token: hasMore ? Buffer.from(String(nextOffset)).toString("base64") : undefined,
    },
  };
}

/**
 * Search for actions that a given subject can perform on a given resource.
 *
 * Covers scenarios:
 *  3. IGA: SOD Violation Detection — What conflicting actions does a user hold?
 *  7. PAM: Standing Privilege Elimination — What permanent destructive actions does this admin hold?
 *  9. ISPM: Over-Provisioned Account Detection — Permitted vs. actual usage?
 * 14. ITDR: Privilege Escalation Detection — What new actions did this user gain?
 */
export function searchActions(request: SearchRequest): SearchResponse {
  const { subject, resource, context, page } = request;
  if (!subject || !resource) {
    return { results: [], page: { count: 0, total: 0 } };
  }

  const limit = page?.limit || 25;
  const offset = page?.token ? parseInt(Buffer.from(page.token, "base64").toString()) : 0;

  // Determine which actions to check — use app-specific actions if available
  const actionsToCheck = getActionsForResource(resource.id);

  const permitted: Array<{ type: string; id: string; properties?: Record<string, any> }> = [];

  for (const action of actionsToCheck) {
    const evalRequest: EvaluationRequest = {
      subject,
      action: { name: action.id },
      resource,
      context,
    };
    const result = evaluate(evalRequest);
    if (result.decision) {
      // Add enrichment from security domain evaluator
      const enrichment = enrichActionResult(action.id, subject.id, resource.id, context);
      const properties = Object.keys(enrichment).length > 0 ? enrichment : undefined;

      permitted.push({
        type: "action",
        id: action.id,
        properties,
      });
    }
  }

  const paged = permitted.slice(offset, offset + limit);
  const nextOffset = offset + limit;
  const hasMore = nextOffset < permitted.length;

  return {
    results: paged,
    page: {
      count: paged.length,
      total: permitted.length,
      next_token: hasMore ? Buffer.from(String(nextOffset)).toString("base64") : undefined,
    },
  };
}

/**
 * Get the relevant action set for a resource.
 * For PAM resources, returns the app-specific action set combined with generic actions.
 * For Todo resources, returns the standard Todo actions.
 */
function getActionsForResource(resourceId: string): Array<{ type: string; id: string }> {
  const appActions = PAM_ACTIONS[resourceId];

  if (appActions && Array.isArray(appActions)) {
    // Return app-specific actions PLUS generic actions that could apply
    const appActionRecords = appActions.map((a: string) => ({ type: "action", id: a }));
    const genericActions = AVAILABLE_ACTIONS.filter((a) =>
      a.id.startsWith("can_") || a.id.startsWith("should_")
    );
    // De-duplicate
    const seen = new Set(appActionRecords.map((a: { id: string }) => a.id));
    const unique = [...appActionRecords];
    for (const ga of genericActions) {
      if (!seen.has(ga.id)) {
        unique.push(ga);
        seen.add(ga.id);
      }
    }
    return unique;
  }

  // Default: return all known actions
  return AVAILABLE_ACTIONS;
}
