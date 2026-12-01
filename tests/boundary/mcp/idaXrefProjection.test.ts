import { rm } from "node:fs/promises";
import { afterEach, expect, it } from "vitest";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { IdaSessionClient } from "../../../src/ida/IdaSessionClient.js";
import { createIdaTarget, RecordingIdaMcp } from "../../fixtures/idaMcp.js";
import { RecordingHexRaysIdaMcp } from "../../fixtures/idaHexRaysMcp.js";
import { closeEnhancedToolResources, connect } from "./enhancedToolsHarness.js";

afterEach(closeEnhancedToolResources);

// These producer replies exercise the real adapter and public MCP projection,
// not an installed IDA engine or its ability to discover these references.
it.each([
  ["modern", false],
  ["modern", true],
  ["modern", undefined],
  ["native", false],
  ["native", true],
  ["native", undefined],
  ["hexrays", false],
  ["hexrays", true],
  ["hexrays", undefined],
] as const)(
  "projects unique IDA source addresses through %s with upstream cap %s",
  async (protocol, more) => {
    const { root, target } = await createIdaTarget();
    const mode = protocol === "native" ? "attached" : "headless";
    const producer =
      protocol === "hexrays"
        ? new RecordingHexRaysIdaMcp(target)
        : new RecordingIdaMcp(target, mode);
    const reads =
      producer instanceof RecordingHexRaysIdaMcp ? producer.reads : producer;
    const response = [
      {
        xrefs: [
          { addr: "0x1004", type: "code", fn: null },
          { addr: "0X001004", type: "data", fn: null },
          { addr: "0x2008", type: "data", fn: null },
          { addr: "0x100c", type: "code", fn: null },
        ],
        ...(more === undefined ? {} : { more }),
        ...(protocol === "native" ? { error: null } : {}),
      },
    ];
    reads.overrideCall = (name) => (name === "xrefs_to" ? response : undefined);
    const ida = new IdaSessionClient(
      {
        command: "fixture",
        args: [],
        env: {},
        mode,
        protocol,
        timeoutMs: 1000,
        workspaceRoot: root,
      },
      target,
      producer,
    );
    const mcp = await connect(ida);
    try {
      const direct = await mcp.callTool({
        name: "xrefs",
        arguments: { address: "0x1000" },
      });
      expect(direct.isError, JSON.stringify(direct.content)).not.toBe(true);
      const evidence = parseEvidence(direct.structuredContent);
      expect
        .soft(evidence.normalized_result)
        .toEqual(["0x1004", "0x2008", "0x100c"]);
      expect(evidence.raw_result).toMatchObject({
        observations: expect.arrayContaining([
          expect.objectContaining({ result: response }),
        ]),
      });

      const paged = await mcp.callTool({
        name: "find_xrefs_to_name",
        arguments: { name: "main", limit: 1, offset: 1 },
      });
      expect(paged.isError, JSON.stringify(paged.content)).not.toBe(true);
      expect(
        parseEvidence(paged.structuredContent).normalized_result,
      ).toMatchObject({
        status: "resolved",
        name: "main",
        address: "0x1000",
        xrefs: ["0x2008"],
        observed_xrefs: 3,
        total_xrefs: more === false ? 3 : null,
        provider_truncated: more ?? null,
        truncated: true,
      });
    } finally {
      expect((await ida.close()).ok).toBe(true);
      await rm(root, { recursive: true, force: true });
    }
  },
);
