import { Request, Response, NextFunction } from "express";

/**
 * API key authentication middleware.
 * Accepts Bearer or Basic authorization headers.
 * Skips auth for the well-known endpoint.
 */
export function authMiddleware(req: Request, res: Response, next: NextFunction): void {
  // Skip auth for discovery endpoint
  if (req.path.startsWith("/.well-known")) {
    next();
    return;
  }

  // Skip auth for health check
  if (req.path === "/health") {
    next();
    return;
  }

  const apiKey = process.env.API_KEY;
  if (!apiKey) {
    // No API key configured = no auth required
    next();
    return;
  }

  const authHeader = req.headers.authorization;
  if (!authHeader) {
    res.status(401).json({ error: "Missing Authorization header" });
    return;
  }

  // Accept "Bearer <key>" or "Basic <key>"
  const token = authHeader.replace(/^(Bearer|Basic)\s+/i, "");
  if (token !== apiKey) {
    res.status(401).json({ error: "Invalid API key" });
    return;
  }

  next();
}
