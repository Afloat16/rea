import { unknownTarget } from "../../domain/targetIdentity.js";
import { expect, it } from "vitest";
import { compareStaticAndObservedEndpointsEvidence } from "./StaticObservedEndpointComparisonService.js";
import { STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE } from "../../contracts/javascript/staticObservedEndpointExample.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import { projectAnalysisError } from "../../domain/analysisErrorProjection.js";
import { summarizeOverBudgetEvidence } from "../analysisView/AnalysisViewService.js";
import { analysisViewCaptureEvidence } from "../../../tests/fixtures/analysisView.js";

const summarySources = () => {
  const input = {
    ...STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE,
    capture: analysisViewCaptureEvidence(),
  };
  const summarize = (record: Evidence) => {
    const result = summarizeOverBudgetEvidence(record);
    if (!result.ok) throw result.error;
    return result.value;
  };
  const summaries = {
    application: summarize(input.application),
    capture: summarize(input.capture),
  };
  const records = new Map(
    [input.application, input.capture, ...Object.values(summaries)].map(
      (record) => [record.evidence_id, record],
    ),
  );
  return { input, summaries, records };
};

const reference = (record: Evidence) => ({
  kind: "retained-evidence" as const,
  evidence_id: record.evidence_id,
});

it.each(["application", "capture", "both", "inline"] as const)(
  "compares complete parent facts when supplied %s summaries",
  async (selection) => {
    const { input, summaries, records } = summarySources();
    const lookup = (id: string) => records.get(id);
    const expected = await compareStaticAndObservedEndpointsEvidence(input);
    if (!expected.ok) throw expected.error;
    expect(expected.value.result.summary.observed_groups).toBeGreaterThan(0);
    const result = await compareStaticAndObservedEndpointsEvidence(
      {
        ...input,
        application:
          selection === "inline"
            ? summaries.application
            : selection === "capture"
              ? input.application
              : reference(summaries.application),
        capture:
          selection === "inline"
            ? summaries.capture
            : selection === "application"
              ? input.capture
              : reference(summaries.capture),
      },
      lookup,
    );
    if (!result.ok) throw result.error;
    expect(result.value.result).toEqual(expected.value.result);
    expect(result.value.evidence.parameters).toEqual(
      expected.value.evidence.parameters,
    );
    expect(result.value.sources.map(({ evidence_id }) => evidence_id)).toEqual([
      input.application.evidence_id,
      input.capture.evidence_id,
    ]);
  },
);

it.each(["application", "capture"] as const)(
  "names the missing complete %s parent and its recovery",
  async (side) => {
    const { input, summaries, records } = summarySources();
    const missing = input[side].evidence_id;
    records.delete(missing);
    const result = await compareStaticAndObservedEndpointsEvidence(
      { ...input, [side]: reference(summaries[side]) },
      (id) => records.get(id),
    );
    expect(result).toMatchObject({
      ok: false,
      error: {
        evidenceId: missing,
        reason: "missing",
        diagnostics: { input_path: [side] },
      },
    });
    if (result.ok) throw new Error("Expected a missing parent refusal");
    const refusal = projectAnalysisError(result.error);
    expect(refusal).toMatchObject({
      code: "invalid_request",
      retry_class: "change_first",
      details: { evidence_id: missing, reason: "missing" },
    });
    expect(refusal.message).toContain(missing);
    expect(refusal.remediation.action).toContain("Evidence bundle");
  },
);

it("supports cancellation at a cooperative boundary before publishing a result", async () => {
  const controller = new AbortController();
  const pending = compareStaticAndObservedEndpointsEvidence(
    STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE,
    undefined,
    { signal: controller.signal },
  );
  controller.abort("stop comparison");
  expect(await pending).toMatchObject({
    ok: false,
    error: { _tag: "AnalysisCancelledError" },
  });
});

it("admits the combined representation before source authentication can clone it", async () => {
  const result = await compareStaticAndObservedEndpointsEvidence({
    ...STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE,
    application: {
      ...STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE.application,
      raw_result: "x".repeat(8 * 1024 * 1024),
    },
  });
  expect(result).toMatchObject({
    ok: false,
    error: {
      _tag: "AnalysisResourceConstraintError",
      operation: "compare_static_and_observed_endpoints",
    },
  });
});

it("locates malformed retained capture facts at the named consumer input", async () => {
  const capture = createEvidence(
    unknownTarget("not-observed"),
    STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE.capture.provider,
    {
      operation: "inspect_web_network_capture",
      parameters: { sensitive_value_count: 0 },
      result: {},
      confidence: "observed",
    },
  );
  const result = await compareStaticAndObservedEndpointsEvidence({
    ...STATIC_OBSERVED_ENDPOINT_COMPARISON_EXAMPLE,
    capture,
  });
  expect(result).toMatchObject({
    ok: false,
    error: {
      _tag: "AnalysisInputError",
      operation: "compare_static_and_observed_endpoints",
      issues: expect.arrayContaining([
        expect.objectContaining({
          path: ["capture", "normalized_result", "format"],
        }),
      ]),
    },
  });
});
