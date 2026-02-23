import { Router, Request, Response } from "express";
import { EvaluationRequest } from "../models/authzen-types";
import { evaluate } from "../engine/policy-engine";

const router = Router();

/**
 * POST /access/v1/evaluation
 * Single access evaluation — the core AuthZEN endpoint.
 */
router.post("/access/v1/evaluation", (req: Request, res: Response) => {
  const body = req.body as EvaluationRequest;

  // Validate required fields
  if (!body.subject || !body.action || !body.resource) {
    res.status(400).json({
      error: "Bad Request",
      message: "subject, action, and resource are required",
    });
    return;
  }

  if (!body.subject.type || !body.subject.id) {
    res.status(400).json({
      error: "Bad Request",
      message: "subject.type and subject.id are required",
    });
    return;
  }

  if (!body.action.name) {
    res.status(400).json({
      error: "Bad Request",
      message: "action.name is required",
    });
    return;
  }

  if (!body.resource.type || !body.resource.id) {
    res.status(400).json({
      error: "Bad Request",
      message: "resource.type and resource.id are required",
    });
    return;
  }

  const result = evaluate(body);
  res.json(result);
});

export default router;
