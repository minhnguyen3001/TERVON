import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ID, FakeEventSource, analysis, calls, finding, json, routeFetch } from "@/test/fakes";
import AnalyzePage from "./page";

const startDemoSession = vi.fn();
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<typeof import("@/lib/api")>()),
  startDemoSession: (...a: unknown[]) => startDemoSession(...a),
}));

beforeEach(() => {
  FakeEventSource.instances = [];
  vi.stubGlobal("EventSource", FakeEventSource);
  startDemoSession.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function pickFile(file: File) {
  fireEvent.change(screen.getByLabelText(/Choose a file/), { target: { files: [file] } });
}

function pasteAndSubmit(text: string) {
  fireEvent.change(screen.getByLabelText("Paste text or a URL"), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze text" }));
}

describe("Analyze page", () => {
  it("test_notice_and_limits_visible", () => {
    routeFetch({});
    render(<AnalyzePage />);
    expect(screen.getByText("Do not upload private material")).toBeTruthy();
    expect(screen.getByText(/Maximum file size: 10 MB/)).toBeTruthy();
    expect(screen.getByText(/20 analyses per hour/)).toBeTruthy();
    expect(screen.getByLabelText(/Choose a file/).getAttribute("type")).toBe("file");
    expect(screen.getByLabelText("Paste text or a URL").tagName).toBe("TEXTAREA");
  });

  it("test_oversize_file_blocked_client_side_with_message", () => {
    const fetchMock = routeFetch({});
    render(<AnalyzePage />);
    const big = new File(["x"], "big.bin");
    Object.defineProperty(big, "size", { value: 10_000_001 });
    pickFile(big);
    fireEvent.click(screen.getByRole("button", { name: "Analyze file" }));
    expect(screen.getByRole("alert").textContent).toBe("This file is larger than the 10 MB limit.");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("blocks an empty file and an empty paste before any request", () => {
    const fetchMock = routeFetch({});
    render(<AnalyzePage />);
    pickFile(new File([], "empty.txt"));
    fireEvent.click(screen.getByRole("button", { name: "Analyze file" }));
    expect(screen.getByRole("alert").textContent).toBe("This file is empty.");
    pasteAndSubmit("   \n ");
    expect(screen.getByRole("alert").textContent).toBe("Paste some text first.");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("uploads the chosen file as multipart field 'file'", async () => {
    const fetchMock = routeFetch({ "POST /api/v1/analyses": () => json(202, { id: ID }) });
    render(<AnalyzePage />);
    pickFile(new File(["From: a@b.c\nSubject: hi\n\nbody"], "mail.eml"));
    fireEvent.click(screen.getByRole("button", { name: "Analyze file" }));
    await screen.findByRole("progressbar");
    const body = fetchMock.mock.calls[0][1]!.body as FormData;
    expect(body).toBeInstanceOf(FormData);
    expect((body.get("file") as File).name).toBe("mail.eml");
  });

  it("test_progress_updates_from_events", async () => {
    const fetchMock = routeFetch({
      "POST /api/v1/analyses": () => json(202, { id: ID }),
      [`GET /api/v1/analyses/${ID}`]: () =>
        json(200, analysis({ findings: [finding({ severity: "HIGH", category: "lure" })] })),
    });
    render(<AnalyzePage />);
    pasteAndSubmit("hello http://x.example");
    const bar = await screen.findByRole("progressbar", { name: "Analysis progress" });
    expect(JSON.parse(fetchMock.mock.calls[0][1]!.body as string)).toEqual({ text: "hello http://x.example" });
    const es = FakeEventSource.last;
    expect(es.url).toBe(`/api/v1/analyses/${ID}/events`);
    expect(bar.getAttribute("aria-valuemin")).toBe("0");
    expect(bar.getAttribute("aria-valuemax")).toBe("100");

    act(() => es.emit("progress", { message: "indicators extracted", progress: 10 }));
    expect(bar.getAttribute("aria-valuenow")).toBe("10");
    expect(screen.getByText("indicators extracted").closest("[aria-live]")).toBeTruthy();
    act(() => es.emit("progress", { message: "engine phishing started", progress: 50 }));
    expect(bar.getAttribute("aria-valuenow")).toBe("50");
    expect(screen.getByText("engine phishing started")).toBeTruthy();
    expect(calls(fetchMock, `GET /api/v1/analyses/${ID}`)).toHaveLength(0);

    act(() => es.emit("end", { status: "succeeded", error: null }));
    expect(es.closed).toBe(true);
    expect(await screen.findByRole("heading", { name: "High (1)" })).toBeTruthy();
    expect(calls(fetchMock, `GET /api/v1/analyses/${ID}`)).toHaveLength(1);
  });

  it("clamps polled progress to 0..100", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    routeFetch({
      "POST /api/v1/analyses": () => json(202, { id: ID }),
      [`GET /api/v1/analyses/${ID}`]: [
        () => json(200, analysis({ status: "running", progress: 250 })),
        () => json(200, analysis({ status: "running", progress: -5 })),
        () => new Promise<Response>(() => {}),
      ],
    });
    render(<AnalyzePage />);
    pasteAndSubmit("text");
    await screen.findByRole("progressbar");
    act(() => FakeEventSource.last.fail());
    const bar = () => screen.getByRole("progressbar");
    await vi.waitFor(() => expect(bar().getAttribute("aria-valuenow")).toBe("100"));
    expect((bar().firstElementChild as HTMLElement).style.width).toBe("100%");
    await act(() => vi.advanceTimersByTimeAsync(1000));
    await vi.waitFor(() => expect(bar().getAttribute("aria-valuenow")).toBe("0"));
  });

  it("refuses a drop of more than one file", () => {
    routeFetch({});
    render(<AnalyzePage />);
    const zone = screen.getByText("Choose a file or drop it here");
    const files = [new File(["a"], "a.txt"), new File(["b"], "b.txt")];
    fireEvent.drop(zone, { dataTransfer: { files } });
    expect(screen.getByRole("alert").textContent).toBe("Only one file at a time");
    expect(screen.getByText("No file selected")).toBeTruthy();
    fireEvent.drop(zone, { dataTransfer: { files: [files[1]] } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText(/Selected: b\.txt/)).toBeTruthy();
  });

  it("falls back to polling every second when the event stream fails", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const fetchMock = routeFetch({
      "POST /api/v1/analyses": () => json(202, { id: ID }),
      [`GET /api/v1/analyses/${ID}`]: [
        () => json(200, analysis({ status: "running", progress: 40 })),
        () => json(200, analysis({ status: "succeeded", findings: [finding({ category: "polled" })] })),
      ],
    });
    render(<AnalyzePage />);
    pasteAndSubmit("text");
    await screen.findByRole("progressbar");
    act(() => FakeEventSource.last.fail());
    expect(FakeEventSource.last.closed).toBe(true);
    await vi.waitFor(() => expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("40"));
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(await screen.findByText("polled")).toBeTruthy();
    expect(calls(fetchMock, `GET /api/v1/analyses/${ID}`)).toHaveLength(2);
  });

  it("says so honestly when polling keeps failing", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    routeFetch({
      "POST /api/v1/analyses": () => json(202, { id: ID }),
      [`GET /api/v1/analyses/${ID}`]: () => {
        throw new TypeError("offline");
      },
    });
    render(<AnalyzePage />);
    pasteAndSubmit("text");
    await screen.findByRole("progressbar");
    act(() => FakeEventSource.last.fail());
    await act(() => vi.advanceTimersByTimeAsync(5000));
    expect((await screen.findByRole("alert")).textContent).toMatch(/Lost contact with the TERVON API/);
  });

  it("closes the event stream on unmount", async () => {
    routeFetch({ "POST /api/v1/analyses": () => json(202, { id: ID }) });
    const { unmount } = render(<AnalyzePage />);
    pasteAndSubmit("text");
    await screen.findByRole("progressbar");
    const es = FakeEventSource.last;
    unmount();
    expect(es.closed).toBe(true);
  });

  it("starts a demo session once on 401 and retries", async () => {
    let release!: () => void;
    startDemoSession.mockReturnValue(new Promise<void>((r) => (release = r)));
    const fetchMock = routeFetch({
      "POST /api/v1/analyses": [() => json(401, { detail: "Not authenticated" }), () => json(202, { id: ID })],
    });
    render(<AnalyzePage />);
    pasteAndSubmit("text");
    expect(await screen.findByText("Starting demo session...")).toBeTruthy();
    release();
    await screen.findByRole("progressbar");
    expect(startDemoSession).toHaveBeenCalledTimes(1);
    expect(calls(fetchMock, "POST /api/v1/analyses")).toHaveLength(2);
  });

  it("shows the API error message when the retry also fails", async () => {
    routeFetch({ "POST /api/v1/analyses": () => json(401, { detail: "Not authenticated" }) });
    render(<AnalyzePage />);
    pasteAndSubmit("text");
    expect((await screen.findByRole("alert")).textContent).toBe("Not authenticated");
    expect(startDemoSession).toHaveBeenCalledTimes(1);
  });
});
