import { createHash } from "node:crypto";
import { crc32 } from "node:zlib";
import { expect, it } from "vitest";

import { toolContract } from "../../../src/contracts/toolContracts.js";
import { sessionOutputSchemas } from "../../../src/contracts/toolOutputSchemaGroups.js";
import { expandToolAvailability } from "../../../src/contracts/toolOutputSchemaPrimitives.js";
import { createApplicationMcpHarness } from "../../fixtures/applicationMcpHarness.js";
import { scenarioCaptureFixture } from "../../fixtures/browserScenarioCapture.js";
import { callOk, structured } from "../../support/mcp/toolResult.js";

it.each([false, true])(
  "compares local captures and PNG artifacts without a browser adapter (load failure %s)",
  async (failed) => {
    const { client } = await createApplicationMcpHarness({
      serverOptions: {
        environment: { REA_MCP_TOOL_FAMILIES: "session,browser" },
        ...(failed
          ? {
              optionalProviderLoadFailures: {
                browserObservation: {
                  providerId: "rea-cdp-browser",
                  reason: "fixture browser import failure",
                },
              },
            }
          : {}),
      },
    });
    const listed = await client.listTools();
    const capture = scenarioCaptureFixture();
    const comparedCapture = await client.callTool({
      name: "compare_web_captures",
      arguments: { before_scenario: capture, after_scenario: capture },
    });
    const screenshot = toolContract("compare_web_screenshots");
    const comparedScreenshot = await client.callTool({
      name: screenshot.name,
      arguments: screenshot.examples[0].input,
    });

    expect(comparedCapture.isError).not.toBe(true);
    expect(comparedScreenshot.isError).not.toBe(true);
    const captureEvidence = toolContract(
      "compare_web_captures",
    ).outputSchema.parse(comparedCapture.structuredContent);
    const screenshotEvidence = screenshot.outputSchema.parse(
      comparedScreenshot.structuredContent,
    );
    expect(captureEvidence).toMatchObject({
      confidence: "derived",
      authority: "analyst-inference",
      normalized_result: { overall_status: "unchanged" },
    });
    expect(screenshotEvidence).toMatchObject({
      confidence: "derived",
      authority: "analyst-inference",
      normalized_result: {
        status: "identical",
        compared_pixels: 1,
        changed_pixels: 0,
      },
    });

    const status = await callOk(client, "binary_session");
    const availability = expandToolAvailability(
      sessionOutputSchemas.binary_session.parse(status.structuredContent).result
        .tool_availability,
    );
    for (const name of ["compare_web_captures", "compare_web_screenshots"]) {
      expect(listed.tools.some((tool) => tool.name === name)).toBe(true);
      expect(availability.find((tool) => tool.name === name)).toMatchObject({
        available: true,
        reason: "available",
      });
    }
    expect(
      availability.find((tool) => tool.name === "list_browser_targets"),
    ).toMatchObject({
      available: false,
      reason: failed ? "provider_unavailable" : "provider_missing",
    });
    const live = await client.callTool({
      name: "list_browser_targets",
      arguments: { cdp_endpoint: "http://127.0.0.1:9222" },
    });
    expect(structured(live)).toMatchObject({
      error: { code: "capability_unavailable" },
    });

    const bytes = Buffer.from("not a PNG");
    const malformed = {
      bytes: bytes.length,
      sha256: createHash("sha256").update(bytes).digest("hex"),
      media_type: "image/png",
      data_base64: bytes.toString("base64"),
    };
    const refused = await client.callTool({
      name: screenshot.name,
      arguments: { before: malformed, after: malformed },
    });
    expect(structured(refused)).toMatchObject({
      error: { code: "invalid_request", category: "invalid_input" },
    });
  },
);

it("preserves the PNG working-memory refusal without a browser adapter", async () => {
  const { client } = await createApplicationMcpHarness({
    serverOptions: {
      environment: { REA_MCP_TOOL_FAMILIES: "session,browser" },
    },
  });
  const example = toolContract("compare_web_screenshots").examples[0].input
    .before;
  const bytes = Buffer.from(example.data_base64, "base64");
  bytes.writeUInt32BE(0x7fff_ffff, 16);
  bytes.writeUInt32BE(crc32(bytes.subarray(12, 29)), 29);
  const oversized = {
    ...example,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    data_base64: bytes.toString("base64"),
  };
  const refused = await client.callTool({
    name: "compare_web_screenshots",
    arguments: { before: oversized, after: oversized },
  });
  expect(structured(refused)).toMatchObject({
    error: {
      code: "resource_constraint",
      retryable: false,
      details: {
        resource: "memory",
        refusal: {
          kind: "fixed_ceiling",
          operation: "compare_web_screenshots",
          limit: 268_435_456,
        },
      },
    },
  });
});
