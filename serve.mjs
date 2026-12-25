// Zero-dependency static server for local testing.
// Sends CORS headers on the public agent artifacts so other agent sites can
// fetch them, as the Open Agentic Web MVP spec requires (§3.3/§3.4).
// Usage: node serve.mjs [port]   (default 8080)
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
const port = Number(process.argv[2] || 8080);
const MIME = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json", ".hocon": "application/json", ".md": "text/markdown", ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json", ".txt": "text/plain", ".xml": "application/xml" };
// Includes the SDK/widget/trust modules: cross-origin ES-module imports
// (the embeddable widget on another site) need CORS just like artifacts.
const PUBLIC_ARTIFACT = /(agent-manifest\.json|\.network\.json|links\.json|agent-mcp\.json|\.well-known\/|\/sdk\/|\/trust\/|openapi\.json|api\.html)/;

createServer(async (req, res) => {
  try {
    let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (path.endsWith("/")) path += "index.html";
    // Containment: resolved file must stay under root; dotfiles denied
    // (except the public .well-known artifacts).
    const file = resolve(join(root, "." + normalize(path)));
    if (file !== resolve(root) && !file.startsWith(resolve(root) + sep)) throw new Error("outside root");
    if (/(^|\/)\.(?!well-known\/)/.test(path)) throw new Error("dotfile");
    const body = await readFile(file);
    const headers = { "Content-Type": MIME[extname(file)] || "application/octet-stream" };
    if (PUBLIC_ARTIFACT.test(path)) headers["Access-Control-Allow-Origin"] = "*";
    if (path.endsWith("/runtime/sandbox-worker.js"))
      headers["Content-Security-Policy"] = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";
    // bridge/ deliberately gets no X-Frame-Options: peer callers load it in a hidden frame.
    res.writeHead(200, headers).end(body);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" }).end("not found");
  }
}).listen(port, "127.0.0.1", () => console.log(`Aegis at http://127.0.0.1:${port}/  (network URL: http://127.0.0.1:${port}/aegis)`));
