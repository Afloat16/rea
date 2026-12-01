import { nugetNupkgSchema } from "../../../src/domain/nuget/nupkg.js";
import { unlink, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { ZipReader } from "@zip.js/zip.js";
import { expect, vi } from "vitest";
import { NUGET_NUPKG_TOOL_CONTRACTS } from "../../../src/contracts/nuget/nupkgToolContracts.js";
import { toolContract } from "../../../src/contracts/toolContracts.js";
import { nugetNupkgSummaryViewResultSchema } from "../../../src/domain/analysisView/analysisViewResult.js";
import { contractNamed } from "../../../src/cli/contractCliDescription.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { parseMcpToolError } from "../../fixtures/mcpToolError.js";
import {
  nugetNupkgFixture,
  nugetNupkgMissingNuspecFixture,
  nugetNupkgMalformedNuspecFixture,
} from "../../../src/nuget/NugetNupkg.fixture.js";
import { ZIP_ZSTANDARD_WINDOW_CEILING } from "../../../src/resources/ZipArtifactReader.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { mcpTest, type TestMcp } from "../../support/mcp/mcpFixture.js";
import { testDeliveryEnvironment } from "../../support/completeEvidenceByDefault.js";

const nupkgContract = contractNamed(
  NUGET_NUPKG_TOOL_CONTRACTS,
  "inspect_nuget_nupkg",
);
const completeNupkgEvidenceSchema = nupkgContract.outputSchema.safeExtend({
  normalized_result: nugetNupkgSchema,
});

const connect = async (mcp: TestMcp) => {
  const session = createTestBinarySession(() => {
    throw new Error("NuGet inspection must not start a deep provider");
  });
  const client = await mcp.connect(createServer({ kind: "session", session }));
  return { client, session };
};

mcpTest.for([
  { name: "missing", fixture: nugetNupkgMissingNuspecFixture },
  { name: "malformed", fixture: nugetNupkgMalformedNuspecFixture },
  {
    name: "unsupported document type",
    fixture: () =>
      nugetNupkgFixture({
        nuspec:
          "<!DOCTYPE package><package><metadata><id>Unexamined</id></metadata></package>",
      }),
  },
])(
  "retains partial metadata coverage for a $name manifest through MCP and summaries",
  async ({ fixture }, { mcp }) => {
    const { client, session } = await connect(mcp);
    try {
      const root = await createTestTempDirectory(
        "rea-nupkg-metadata-coverage-",
      );
      const path = join(root, "Unknown.Package.nupkg");
      const bytes = await fixture();
      await writeFile(path, bytes);
      const response = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path },
      });
      expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
      const evidence = completeNupkgEvidenceSchema.parse(
        response.structuredContent,
      );
      expect(evidence.normalized_result).toMatchObject({
        identity: null,
        artifact: {
          path,
          bytes: bytes.length,
          sha256: createHash("sha256").update(bytes).digest("hex"),
        },
        coverage: { status: "partial" },
      });
      expect(evidence.normalized_result.contents).toContainEqual(
        expect.objectContaining({ path: "lib/net8.0/Demo.dll" }),
      );

      await unlink(path);
      const responseView = await client.callTool({
        name: "inspect_analysis_view",
        arguments: {
          source: {
            kind: "retained-evidence",
            evidence_id: evidence.evidence_id,
          },
          view: { kind: "summary" },
        },
      });
      expect(
        responseView.isError,
        JSON.stringify(responseView.content),
      ).not.toBe(true);
      const view = nugetNupkgSummaryViewResultSchema.parse(
        toolContract("inspect_analysis_view").outputSchema.parse(
          responseView.structuredContent,
        ).normalized_result,
      );
      expect(view).toMatchObject({
        parent_evidence_id: evidence.evidence_id,
        summary: {
          identity: null,
          coverage: {
            status: "partial",
            entries: evidence.normalized_result.contents.length,
          },
        },
      });
    } finally {
      await session.close();
    }
  },
);

mcpTest(
  "advertises inspect_nuget_nupkg and reads package identity",
  async ({ mcp }) => {
    const { client, session } = await connect(mcp);
    try {
      const advertised = (await client.listTools()).tools.find(
        (tool) => tool.name === "inspect_nuget_nupkg",
      );
      expect(advertised?.annotations).toMatchObject({
        readOnlyHint: false,
        idempotentHint: true,
      });
      const root = await createTestTempDirectory("rea-nupkg-mcp-");
      const path = join(root, "Demo.Package.nupkg");
      await writeFile(path, await nugetNupkgFixture());
      const response = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path },
      });
      expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
      const evidence = completeNupkgEvidenceSchema.parse(
        response.structuredContent,
      );
      expect(evidence.normalized_result.identity?.id).toBe("Demo.Package");
      expect(evidence.normalized_result.identity?.version).toBe("1.2.3");
    } finally {
      await session.close();
    }
  },
);

mcpTest(
  "advises a fixed allowance, not more memory, for a Zstandard window refusal",
  async ({ mcp }) => {
    const { client, session } = await connect(mcp);
    const refusal = Object.assign(new Error("Frame requires too much memory"), {
      code: "ZSTD_error_frameParameter_windowTooLarge",
    });
    const original = ZipReader.prototype.getEntriesGenerator;
    const enumeration = vi
      .spyOn(ZipReader.prototype, "getEntriesGenerator")
      .mockImplementation(async function* (this: ZipReader<unknown>, options) {
        for await (const entry of original.call(this, options)) {
          if (entry.filename === "Demo.Package.nuspec" && !entry.directory) {
            entry.compressionMethod = 93;
            entry.getData = () => Promise.reject(refusal);
          }
          yield entry;
        }
        return true;
      });
    try {
      const root = await createTestTempDirectory("rea-nupkg-mcp-");
      const path = join(root, "Demo.Package.nupkg");
      await writeFile(path, await nugetNupkgFixture());
      const response = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path },
      });
      const { error } = parseMcpToolError(response);
      expect(error).toMatchObject({
        code: "resource_constraint",
        retryable: false,
        details: {
          refusal: {
            kind: "fixed_ceiling",
            limit: ZIP_ZSTANDARD_WINDOW_CEILING.limit,
            unit: ZIP_ZSTANDARD_WINDOW_CEILING.unit,
            narrowing: ZIP_ZSTANDARD_WINDOW_CEILING.narrowing,
          },
        },
      });
    } finally {
      enumeration.mockRestore();
      await session.close();
    }
  },
);

mcpTest(
  "reports a Zstandard dictionary member as an unsupported target, not a malformed package",
  async ({ mcp }) => {
    const { client, session } = await connect(mcp);
    const refusal = Object.assign(new Error("Dictionary mismatch"), {
      code: "ZSTD_error_dictionary_wrong",
    });
    const original = ZipReader.prototype.getEntriesGenerator;
    const enumeration = vi
      .spyOn(ZipReader.prototype, "getEntriesGenerator")
      .mockImplementation(async function* (this: ZipReader<unknown>, options) {
        for await (const entry of original.call(this, options)) {
          if (entry.filename === "Demo.Package.nuspec" && !entry.directory) {
            entry.compressionMethod = 93;
            entry.getData = () => Promise.reject(refusal);
          }
          yield entry;
        }
        return true;
      });
    try {
      const root = await createTestTempDirectory("rea-nupkg-mcp-");
      const path = join(root, "Demo.Package.nupkg");
      await writeFile(path, await nugetNupkgFixture());
      const response = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path },
      });
      const { error } = parseMcpToolError(response);
      expect(error.code).toBe("unsupported_target");
      expect(error.message).toMatch(/Zstandard dictionary/u);
    } finally {
      enumeration.mockRestore();
      await session.close();
    }
  },
);

mcpTest(
  "summarizes a package over the agent result budget and keeps complete Evidence retained",
  async ({ mcp }) => {
    const session = createTestBinarySession(() => {
      throw new Error("NuGet inspection must not start a deep provider");
    });
    const environment = testDeliveryEnvironment(process.env, "budgeted");
    const client = await mcp.connect(
      createServer({ kind: "session", session }, { environment }),
      undefined,
      undefined,
      "budgeted",
    );
    try {
      const root = await createTestTempDirectory("rea-nupkg-mcp-");
      const small = join(root, "Small.nupkg");
      await writeFile(small, await nugetNupkgFixture());
      const inline = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path: small },
      });
      expect(inline.isError, JSON.stringify(inline.content)).not.toBe(true);
      expect(
        completeNupkgEvidenceSchema.parse(inline.structuredContent).operation,
      ).toBe("inspect_nuget_nupkg");

      const large = join(root, "Large.nupkg");
      const members = Object.fromEntries(
        Array.from({ length: 400 }, (_, index) => [
          `lib/net8.0/Generated.Member.${String(index).padStart(4, "0")}.dll`,
          "x",
        ]),
      );
      await writeFile(
        large,
        await nugetNupkgFixture({ extraMembers: members }),
      );
      const summarized = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path: large },
      });
      expect(summarized.isError, JSON.stringify(summarized.content)).not.toBe(
        true,
      );
      const summary = nupkgContract.outputSchema.parse(
        summarized.structuredContent,
      );
      expect(summary).toMatchObject({
        operation: "inspect_analysis_view",
        normalized_result: {
          kind: "summary",
          parent_operation: "inspect_nuget_nupkg",
          summary: { identity: { id: "Demo.Package" } },
        },
      });
      const { parent_evidence_id: parentId, summary: facts } =
        summary.normalized_result as {
          readonly parent_evidence_id: string;
          readonly summary: { readonly content_count: number };
        };
      const complete = await client.callTool({
        name: "inspect_nuget_nupkg",
        arguments: { path: large, detail: "complete" },
      });
      const evidence = completeNupkgEvidenceSchema.parse(
        complete.structuredContent,
      );
      expect(evidence.evidence_id).toBe(parentId);
      expect(facts.content_count).toBe(
        evidence.normalized_result.contents.length,
      );
    } finally {
      await session.close();
    }
  },
);
