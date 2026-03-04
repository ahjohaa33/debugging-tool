#!/usr/bin/env node
import yargs from "yargs";
import { hideBin } from "yargs/helpers";
import chalk from "chalk";
import { runScan } from "./scan.js";
import { saveSnapshot, loadSnapshot } from "./snapshot.js";
import { diffSnapshots } from "./diff.js";
import fs from "fs/promises";

const argv = yargs(hideBin(process.argv))
  .option("url", { type: "string", demandOption: true, describe: "Target URL" })
  .option("out", { type: "string", default: "report.json", describe: "Output report file" })
  .option("headful", { type: "boolean", default: false, describe: "Run with visible browser" })
  .option("wait", { type: "number", default: 2500, describe: "Extra wait after load (ms)" })
  .option("probe", { type: "boolean", default: false, describe: "Probe submit buttons (safe click)" })
  .option("probeDelay", { type: "number", default: 1500, describe: "Wait after each probe click (ms)" })
  .option("store", { type: "boolean", default: true, describe: "Store snapshot for change detection" })
  .option("diff", { type: "boolean", default: true, describe: "Compare with previous snapshot if exists" })
  .help()
  .parseSync();

const main = async () => {
  const url = argv.url.trim();
  console.log(chalk.cyan(`\n🔎 Scanning: ${url}`));
  if (argv.probe) console.log(chalk.yellow(`🧪 Probe mode: ON (safe submit clicks)`));
  console.log("");

  const report = await runScan({
    url,
    headful: argv.headful,
    extraWaitMs: argv.wait,
    probeSubmit: argv.probe,
    probeDelayMs: argv.probeDelay
  });

  await fs.writeFile(argv.out, JSON.stringify(report, null, 2), "utf8");
  console.log(chalk.green(`✅ Report written: ${argv.out}`));

  if (argv.store || argv.diff) {
    const prev = await loadSnapshot(url).catch(() => null);

    if (argv.store) {
      await saveSnapshot(url, report);
      console.log(chalk.gray(`📦 Snapshot stored for change detection.`));
    }

    if (argv.diff && prev) {
      const d = diffSnapshots(prev, report);
      if (d.changed) {
        console.log(chalk.yellow(`\n🧾 Changes since last scan:`));
        console.log(chalk.yellow(JSON.stringify(d.summary, null, 2)));
      } else {
        console.log(chalk.gray(`\nNo changes detected since last scan.`));
      }
    } else if (argv.diff && !prev) {
      console.log(chalk.gray(`\nNo previous snapshot found to diff against.`));
    }
  }

  console.log(chalk.cyan(`\n🖥️ Visual UI viewer:`));
  console.log(chalk.cyan(`Open ui/index.html and load ${argv.out}\n`));
};

main().catch((err) => {
  console.error(chalk.red(`❌ Scan failed:`), err);
  process.exit(1);
});