---
name: downsync
description: Use when hunting HTTP request smuggling or desync on an in-scope web target, especially behind a CDN, load balancer or reverse proxy that serves HTTP/2 or HTTP/3. Runs the same timing probes over HTTP/1.1, HTTP/2 and HTTP/3 and reports which protocol path lets them through.
---

# Hunting desync with downsync

1. Confirm scope first: `check_scope` (MCP) or `downsync check URL --scope scope.txt`. Out of scope is final.
   Never retry the same host through an IP, another hostname, a redirect or another tool.
2. Find a path that answers POST quickly (an API route, a search endpoint). Timing is cleaner there.
3. Run all three protocols: `downsync scan URL --scope scope.txt --evidence evidence.md --json out.json`.
4. Read the differential lines first. "h2 rejected, h3 desync" means the HTTP/3 codec skips a check the
   HTTP/2 codec makes: that is the report.
5. A `desync` verdict is a timing signal. Before reporting, re-run that single probe
   (`--protocols h3 --probes te-header --confirm 4`) and confirm by hand using only your own requests.
   Do not try to capture other users' requests.
6. `rejected` and `clean` everywhere means the edge validates or re-frames. Move on.
7. Put the evidence block (`--evidence`) in the report with the exact probe id and protocol.
