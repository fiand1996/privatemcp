import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { LocalServerDriver } from "../src/features/servers/drivers/local.driver.js";

let tempDir: string;
const driver = new LocalServerDriver();

describe("Batch 1 File & Search Tools (LocalServerDriver)", () => {
  before(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "privatemcp-batch1-"));
    await fs.mkdir(path.join(tempDir, "nested", "sub"), { recursive: true });
    await fs.mkdir(path.join(tempDir, "node_modules", "ignored"), { recursive: true });

    const lines = Array.from({ length: 20 }, (_, i) => `line-${i + 1}: value=${(i + 1) * 10}`);
    await fs.writeFile(path.join(tempDir, "app.log"), `${lines.join("\n")}\n`, "utf8");
    await fs.writeFile(
      path.join(tempDir, "nginx.conf"),
      [
        "server {",
        "  listen 80;",
        "  proxy_pass http://127.0.0.1:3000;",
        "  # duplicate token foo",
        "  # duplicate token foo",
        "}",
      ].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tempDir, "nested", "docker-compose.yml"),
      "services:\n  api:\n    image: privatemcp:latest\n",
      "utf8",
    );
    await fs.writeFile(
      path.join(tempDir, "node_modules", "ignored", "should-skip.yml"),
      "proxy_pass ignored\n",
      "utf8",
    );
  });

  after(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it("readFile supports startLine/endLine with lineNumbers and tailLines", async () => {
    const logPath = path.join(tempDir, "app.log");

    const range = await driver.readFile(logPath, {
      startLine: 5,
      endLine: 7,
      lineNumbers: true,
    });
    assert.equal(
      range,
      "5: line-5: value=50\n6: line-6: value=60\n7: line-7: value=70",
    );

    const tail = await driver.readFile(logPath, { tailLines: 3 });
    assert.match(tail, /line-18: value=180/);
    assert.match(tail, /line-20: value=200/);
    assert.doesNotMatch(tail, /line-1: value=10/);
  });

  it("editFile performs unique replacement, rejects ambiguous match, and supports replaceAll", async () => {
    const confPath = path.join(tempDir, "nginx.conf");

    // Unique edit succeeds
    const editRes = await driver.editFile(confPath, {
      oldText: "proxy_pass http://127.0.0.1:3000;",
      newText: "proxy_pass http://127.0.0.1:3400;",
    });
    assert.equal(editRes.ok, true);
    assert.equal(editRes.replacements, 1);
    const updated = await driver.readFile(confPath);
    assert.match(updated, /proxy_pass http:\/\/127\.0\.0\.1:3400;/);

    // Ambiguous edit rejected when replaceAll is false
    await assert.rejects(
      () =>
        driver.editFile(confPath, {
          oldText: "duplicate token foo",
          newText: "updated token bar",
        }),
      /matched 2 occurrences/,
    );

    // replaceAll replaces both occurrences
    const allRes = await driver.editFile(confPath, {
      oldText: "duplicate token foo",
      newText: "updated token bar",
      replaceAll: true,
    });
    assert.equal(allRes.replacements, 2);
  });

  it("searchFiles finds literal and regex patterns while skipping node_modules", async () => {
    const literalRes = await driver.searchFiles({
      path: tempDir,
      pattern: "proxy_pass",
    });
    assert.equal(literalRes.matches.length, 1);
    assert.ok(literalRes.matches[0].file.endsWith("nginx.conf"));
    assert.equal(literalRes.matches[0].line, 3);

    const regexRes = await driver.searchFiles({
      path: tempDir,
      pattern: "value=(190|200)",
      regex: true,
      glob: "*.log",
    });
    assert.equal(regexRes.matches.length, 2);
  });

  it("findFiles finds matching globs recursively and skips node_modules", async () => {
    const ymlRes = await driver.findFiles({
      path: tempDir,
      pattern: "*.yml",
      type: "file",
    });
    assert.equal(ymlRes.paths.length, 1);
    assert.ok(ymlRes.paths[0].endsWith("docker-compose.yml"));
  });
});
