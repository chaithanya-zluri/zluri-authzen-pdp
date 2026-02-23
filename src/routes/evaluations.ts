import { Router, Request, Response } from "express";
import { EvaluationsRequest, EvaluationRequest, EvaluationResponse } from "../models/authzen-types";
import { evaluate } from "../engine/policy-engine";

const router = Router();

/**
 * POST /access/v1/evaluations
 * Batch access evaluations — evaluates multiple requests in a single call.
 * Supports execution semantics: execute_all, deny_on_first_deny, permit_on_first_permit.
 */
router.post("/access/v1/evaluations", (req: Request, res: Response) => {
  const body = req.body as EvaluationsRequest;

  if (!body.evaluations || !Array.isArray(body.evaluations)) {
    res.status(400).json({
      error: "Bad Request",
      message: "evaluations array is required",
    });
    return;
  }

  // Top-level subject/action/resource serve as defaults
  const defaultSubject = body.subject;
  const defaultAction = body.action;
  const defaultResource = body.resource;
  const defaultContext = body.context;

  const semantic = body.options?.evaluations_semantic || "execute_all";
  const results: EvaluationResponse[] = [];

  for (const evaluation of body.evaluations) {
    // Merge defaults with per-evaluation overrides
    const request: EvaluationRequest = {
      subject: evaluation.subject || defaultSubject!,
      action: evaluation.action || defaultAction!,
      resource: mergeResource(defaultResource, evaluation.resource),
      context: { ...defaultContext, ...evaluation.context },
    };

    const result = evaluate(request);
    results.push(result);

    // Early termination based on semantic
    if (semantic === "deny_on_first_deny" && !result.decision) {
      break;
    }
    if (semantic === "permit_on_first_permit" && result.decision) {
      break;
    }
  }

  res.json({ evaluations: results });
});

function mergeResource(
  defaultResource: any | undefined,
  overrideResource: any | undefined
): any {
  if (!defaultResource && !overrideResource) {
    return { type: "", id: "" };
  }
  if (!defaultResource) return overrideResource!;
  if (!overrideResource) return defaultResource;

  return {
    ...defaultResource,
    ...overrideResource,
    properties: {
      ...defaultResource.properties,
      ...overrideResource.properties,
    },
  };
}

export default router;
