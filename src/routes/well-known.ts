import { Router, Request, Response } from "express";

const router = Router();

/**
 * GET /.well-known/authzen-configuration
 * AuthZEN PDP discovery endpoint.
 */
router.get("/.well-known/authzen-configuration", (req: Request, res: Response) => {
  const baseUrl = process.env.PDP_BASE_URL || `${req.protocol}://${req.get("host")}`;

  res.json({
    issuer: baseUrl,
    access_evaluation_endpoint: `${baseUrl}/access/v1/evaluation`,
    access_evaluations_endpoint: `${baseUrl}/access/v1/evaluations`,
    subject_search_endpoint: `${baseUrl}/access/v1/search/subject`,
    resource_search_endpoint: `${baseUrl}/access/v1/search/resource`,
    action_search_endpoint: `${baseUrl}/access/v1/search/action`,
  });
});

export default router;
