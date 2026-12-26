import { Router } from "express";
import { buildOpenApiSpec } from "./spec.js";

export const openApiRouter = Router();

openApiRouter.get("/openapi.json", (_req, res) => {
  res.json(buildOpenApiSpec());
});

openApiRouter.get("/docs", (_req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>PrivateMCP OpenAPI 3.1</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #09090b; color: #fafafa; padding: 2rem; max-width: 900px; margin: 0 auto; }
    a { color: #3b82f6; }
    pre { background: #101013; border: 1px solid #27272a; padding: 1rem; border-radius: 8px; overflow: auto; font-size: 12px; }
  </style>
</head>
<body>
  <h1>PrivateMCP OpenAPI 3.1</h1>
  <p>Raw JSON specification: <a href="/api/openapi.json">/api/openapi.json</a></p>
  <pre id="spec">Loading...</pre>
  <script>
    fetch('/api/openapi.json').then(r => r.json()).then(d => {
      document.getElementById('spec').textContent = JSON.stringify(d, null, 2);
    });
  </script>
</body>
</html>`);
});
