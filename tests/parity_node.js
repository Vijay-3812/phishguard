/* Node side of the Python<->JS parity test: emits feature vectors + probabilities. */
"use strict";
const fs = require("fs");
const path = require("path");
const root = path.resolve(__dirname, "..");
const F = require(path.join(root, "extension/shared/features.js"));
const M = require(path.join(root, "extension/shared/model.js"));
const model = JSON.parse(fs.readFileSync(path.join(root, "extension/shared/model.json"), "utf8"));
M.setModel(model);
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures.json"), "utf8"));
fixtures.forEach((f) => {
  const vec = F.fullVector(f.url, f.page || {});
  const prob = M.predictProbability(vec);
  console.log(JSON.stringify({ url: f.url, vec, prob: Math.round(prob * 10000) / 10000 }));
});
