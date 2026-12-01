"use strict";

const fs = require("node:fs");
const path = require("node:path");

// The repository keeps index.html at the project root, while server.js serves
// static files from a public directory. Copy the root page into public when
// the server starts (Render builds and starts in a fresh container).
const rootDir = __dirname;
const publicDir = path.join(rootDir, "public");
const rootIndex = path.join(rootDir, "index.html");
const publicIndex = path.join(publicDir, "index.html");

fs.mkdirSync(publicDir, { recursive: true });
if (fs.existsSync(rootIndex)) {
  fs.copyFileSync(rootIndex, publicIndex);
}

require(path.join(rootDir, "server.js"));
