// Entry point for hosting vulns-mcp as a remote MCP server (Streamable HTTP at /mcp), e.g. as a
// Node.js app on Hostinger, which sets PORT. Same as `node src/index.js --http`.
// Not part of the npm package: `npx vulns-mcp` keeps running over stdio.
//
// No top-level await: Hostinger's LiteSpeed loads this file with require(), which cannot load an
// ES module that awaits at the top level. PORT may be a number or a socket path; both work.

import { openArchive, log } from './src/server.js';
import { startHttp } from './src/http.js';

// The site publishes new data up to four times a day; asking every 15 minutes (a conditional request,
// answered with an empty 304 when nothing changed) keeps this server at most minutes behind it.
const CHECK_EVERY_MS = 15 * 60 * 1000;
const getArchive = openArchive({ refreshAfterMs: CHECK_EVERY_MS }, { refreshEveryMs: CHECK_EVERY_MS });
// The public address, for the links, canonical URL and server card on the pages it serves.
const publicUrl = process.env.VULNS_PUBLIC_URL || 'https://mcp.vulns.today';
startHttp({ port: process.env.PORT || 3000, getArchive, publicUrl }).catch((err) => {
  log('could not start the HTTP server:', err?.stack || err);
  process.exit(1);
});
