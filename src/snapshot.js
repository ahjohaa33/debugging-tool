import fs from "fs/promises";
import path from "path";
import crypto from "crypto";

const DIR = path.resolve("scans");

function keyForUrl(url) {
  return crypto.createHash("sha256").update(url).digest("hex").slice(0, 16);
}

export async function saveSnapshot(url, report) {
  await fs.mkdir(DIR, { recursive: true });
  const key = keyForUrl(url);
  const file = path.join(DIR, `${key}.json`);
  await fs.writeFile(file, JSON.stringify(report, null, 2), "utf8");
}

export async function loadSnapshot(url) {
  const key = keyForUrl(url);
  const file = path.join(DIR, `${key}.json`);
  const txt = await fs.readFile(file, "utf8");
  return JSON.parse(txt);
}