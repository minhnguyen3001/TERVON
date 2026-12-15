import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { withDemoSession } from "./AnalysisRunner";

const startDemoSession = vi.fn();
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<typeof import("@/lib/api")>()),
  startDemoSession: (...a: unknown[]) => startDemoSession(...a),
}));

afterEach(() => startDemoSession.mockReset());

describe("withDemoSession", () => {
  it("does not start a demo session once aborted", async () => {
    const ctrl = new AbortController();
    const call = vi.fn(async () => {
      ctrl.abort();
      throw new ApiError(401, "Not authenticated");
    });
    const onStarting = vi.fn();
    await expect(withDemoSession(call, onStarting, ctrl.signal)).rejects.toThrow();
    expect(onStarting).not.toHaveBeenCalled();
    expect(startDemoSession).not.toHaveBeenCalled();
    expect(call).toHaveBeenCalledTimes(1);
  });
});
