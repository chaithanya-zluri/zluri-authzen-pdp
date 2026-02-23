import express from "express";
import cors from "cors";
import dotenv from "dotenv";

import evaluationRouter from "./routes/evaluation";
import evaluationsRouter from "./routes/evaluations";
import searchRouter from "./routes/search";
import wellKnownRouter from "./routes/well-known";
import { authMiddleware } from "./middleware/auth";
import { errorHandler } from "./middleware/error-handler";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 8080;

// Middleware
app.use(cors());
app.use(express.json());
app.use(authMiddleware);

// Request logging
app.use((req, _res, next) => {
  if (req.path !== "/health") {
    console.log(`${new Date().toISOString()} ${req.method} ${req.path}`);
  }
  next();
});

// Health check
app.get("/health", (_req, res) => {
  res.json({ status: "ok", service: "zluri-authzen-pdp" });
});

// AuthZEN routes
app.use(evaluationRouter);
app.use(evaluationsRouter);
app.use(searchRouter);
app.use(wellKnownRouter);

// Error handling
app.use(errorHandler);

// Start server
app.listen(PORT, () => {
  console.log(`Zluri AuthZEN PDP running on port ${PORT}`);
  console.log(`  Evaluation:  POST http://localhost:${PORT}/access/v1/evaluation`);
  console.log(`  Evaluations: POST http://localhost:${PORT}/access/v1/evaluations`);
  console.log(`  Search:      POST http://localhost:${PORT}/access/v1/search/{subject,resource,action}`);
  console.log(`  Discovery:   GET  http://localhost:${PORT}/.well-known/authzen-configuration`);
});

export default app;
