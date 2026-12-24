"use strict";
// The reply still being written is redrawn about 20 times a second. A turn with 1,000 finished tool
// calls re-wrapped every one of them each time, which took a full core. An item that is finished
// draws the same rows until one of its fields or the look of the screen changes, so keep them.
const KEYS = ["type", "status", "full", "text", "name", "label", "detail", "result", "diff", "input", "start", "end", "interrupted"]; // every item field the transcript draws from

function settled(it) {
  if (it.type === "text") return it.shown >= it.full.length; // still typing out
  if (it.type === "tool") return !!it.end && (it.status === "ok" || it.status === "err"); // no end time = its clock still runs
  return true;
}

function createItemRows() {
  const kept = new WeakMap(); // a dropped item frees its rows
  return {
    // look = everything outside the item that changes its rows (width, colours, expanded, ...)
    get(it, look) { const c = kept.get(it); return c && c.look === look && settled(it) && KEYS.every((k, i) => it[k] === c.vals[i]) ? c : null; },
    // prev = the item type the next item is spaced against
    keep(it, look, lines, prev) { if (settled(it)) kept.set(it, { look, vals: KEYS.map((k) => it[k]), lines, prev }); },
  };
}

module.exports = { createItemRows, settled };
