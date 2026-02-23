import { Router, Request, Response } from "express";
import { SearchRequest } from "../models/authzen-types";
import { searchSubjects, searchResources, searchActions } from "../engine/search-engine";

const router = Router();

/**
 * POST /access/v1/search/subject
 * Find subjects that can perform a given action on a given resource.
 */
router.post("/access/v1/search/subject", (req: Request, res: Response) => {
  const body = req.body as SearchRequest;
  const result = searchSubjects(body);
  res.json(result);
});

/**
 * POST /access/v1/search/resource
 * Find resources that a given subject can access with a given action.
 */
router.post("/access/v1/search/resource", (req: Request, res: Response) => {
  const body = req.body as SearchRequest;
  const result = searchResources(body);
  res.json(result);
});

/**
 * POST /access/v1/search/action
 * Find actions that a given subject can perform on a given resource.
 */
router.post("/access/v1/search/action", (req: Request, res: Response) => {
  const body = req.body as SearchRequest;
  const result = searchActions(body);
  res.json(result);
});

export default router;
