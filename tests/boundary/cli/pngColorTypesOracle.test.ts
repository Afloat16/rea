import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";

import { digestCanonicalValue } from "../../../src/domain/canonicalDigest.js";
import { createWebScreenshotArtifact } from "../../../src/domain/webScreenshot.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { cliTest } from "../../support/cli/cliFixture.js";

const corpus = JSON.parse(
  await readFile(
    new URL("../../fixtures/pngColorTypes/vectors.json", import.meta.url),
    "utf8",
  ),
) as {
  width: number;
  height: number;
  vectors: {
    name: string;
    reference: string;
    producer: string;
    filtered: string;
    changed: string;
  }[];
};

expect(corpus.vectors.map(({ name }) => name).sort()).toEqual([
  "gray-1",
  "gray-2",
  "gray-4",
  "gray-8",
  "gray-alpha-8",
  "indexed-1",
  "indexed-2",
  "indexed-4",
  "indexed-8",
]);

for (const vector of corpus.vectors) {
  cliTest(
    `compares producer ${vector.name} PNGs against independent RGBA pixels`,
    async ({ cli }) => {
      const root = await createTestTempDirectory("rea-png-color-oracle-");
      const artifacts = [
        vector.reference,
        vector.producer,
        vector.filtered,
        vector.changed,
      ].map((encoded) =>
        createWebScreenshotArtifact(Buffer.from(encoded, "base64")),
      );
      const paths = artifacts.map((_, index) => join(root, `${index}.json`));
      for (const [index, artifact] of artifacts.entries())
        await writeFile(paths[index]!, JSON.stringify(artifact));

      for (const [before, after, changed] of [
        [0, 1, false],
        [0, 2, false],
        [2, 3, true],
      ] as const) {
        const result = await cli.run({
          arguments: [
            "compare-web-screenshots",
            paths[before]!,
            paths[after]!,
            "--json",
          ],
          environment: process.env,
        });
        expect(result.exitCode, result.stderr).toBe(0);
        expect(result.signal).toBeNull();
        const pixels = corpus.width * corpus.height;
        expect(result.json).toMatchObject({
          operation: "compare_web_screenshots",
          confidence: "derived",
          authority: "analyst-inference",
          parameters: {
            before_artifact_sha256: artifacts[before]!.sha256,
            after_artifact_sha256: artifacts[after]!.sha256,
            comparison_input_sha256: digestCanonicalValue({
              before: artifacts[before]!,
              after: artifacts[after]!,
              channel_threshold: 0,
            }),
          },
          normalized_result: {
            status: changed ? "different" : "identical",
            before: { width: corpus.width, height: corpus.height },
            after: { width: corpus.width, height: corpus.height },
            compared_pixels: pixels,
            changed_pixels: changed ? 1 : 0,
            changed_ratio: changed ? 1 / pixels : 0,
            maximum_channel_delta: changed ? 32 : 0,
            mean_absolute_channel_delta: changed ? 32 / (pixels * 4) : 0,
          },
        });
      }
      for (const [index, artifact] of artifacts.entries())
        expect(await readFile(paths[index]!, "utf8")).toBe(
          JSON.stringify(artifact),
        );
    },
  );
}
