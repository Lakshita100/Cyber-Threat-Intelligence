import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import IocSearchPage from "./IocSearchPage";
import * as api from "../api";

const STATS: api.IocStats = {
  total_iocs: 3,
  total_findings: 4,
  by_type: [
    { type: "ipv4", count: 2, examples: ["178[.]62[.]3[.]223", "162[.]243[.]103[.]246"] },
    { type: "cve", count: 1, examples: ["CVE-2024-3094"] },
  ],
  recent: [
    {
      indicator_type: "ipv4",
      indicator_value: "178[.]62[.]3[.]223",
      occurrences: 1,
      risk_score: 62,
      severity: "medium",
      sources: ["feodo_tracker"],
      source_name: "feodo_tracker",
      last_seen: "2026-08-18T07:45:02.340294+00:00",
    },
  ],
};

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    searchIocs: vi.fn(),
    fetchIocStats: vi.fn(),
    fetchIocSuggestions: vi.fn(),
  };
});

function renderPage() {
  return render(
    <MemoryRouter>
      <IocSearchPage />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  localStorage.clear();
  vi.mocked(api.searchIocs).mockReset();
  vi.mocked(api.fetchIocStats).mockReset();
  vi.mocked(api.fetchIocStats).mockResolvedValue(STATS);
  vi.mocked(api.fetchIocSuggestions).mockReset();
  vi.mocked(api.fetchIocSuggestions).mockResolvedValue({ items: [] });
});

describe("IocSearchPage", () => {
  it("renders the search form", async () => {
    renderPage();
    expect(
      screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9, CVE-2024-1234/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Search" })).toBeInTheDocument();
    expect(await screen.findByText("IOC DATABASE")).toBeInTheDocument();
  });

  it("shows real statistics from the backend on load", async () => {
    renderPage();
    expect(await screen.findByText("Total Indicators")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("WHAT CAN YOU SEARCH?")).toBeInTheDocument();
    expect(screen.getByText("RECENT IOC ACTIVITY")).toBeInTheDocument();
    expect((await screen.findAllByText("178[.]62[.]3[.]223")).length).toBeGreaterThan(0);
  });

  it("shows a useful empty state when no matches are found", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({ count: 0, items: [], detected_type: "ipv4", normalized: "192.0.2.1" });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "192.0.2.1");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("No matching indicators found")).toBeInTheDocument();
    expect(screen.getByText(/removing the IOC type filter/)).toBeInTheDocument();
  });

  it("renders matching findings in a table", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({
      count: 1,
      detected_type: "cve",
      normalized: "cve-2024-1234",
      items: [
        {
          id: 1,
          event_id: "evt-1",
          source_name: "darknet_paste",
          source_type: "darknet",
          source_url: null,
          record_id: null,
          indicator_type: "cve",
          indicator_value: "CVE-2024-1234",
          defanged: false,
          confidence: 0.8,
          risk_score: 0.9,
          severity: "high",
          created_at: "2026-08-14T00:00:00+00:00",
        },
      ],
    });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "CVE-2024-1234");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText(/1 matching indicator found/)).toBeInTheDocument();
    expect((await screen.findAllByText("CVE-2024-1234")).length).toBeGreaterThan(0);
    expect(screen.getByText(/detected CVE/)).toBeInTheDocument();
  });

  it("searches on Enter", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({ count: 0, items: [], detected_type: "ipv4", normalized: "178.62.3.223" });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "178.62.3.223{Enter}");

    await waitFor(() => expect(api.searchIocs).toHaveBeenCalledWith("178.62.3.223", undefined));
  });

  it("browses a type when a quick filter is clicked", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({ count: 2, items: [], detected_type: "ipv4", normalized: "" });
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByRole("button", { name: /ipv4/ }));

    await waitFor(() => expect(api.searchIocs).toHaveBeenCalledWith("", "ipv4"));
  });

  it("runs a search when an example chip is clicked", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({ count: 0, items: [], detected_type: "ipv4", normalized: "178.62.3.223" });
    const user = userEvent.setup();
    renderPage();

    const chips = await screen.findAllByText("178[.]62[.]3[.]223");
    await user.click(chips[0]);

    await waitFor(() => expect(api.searchIocs).toHaveBeenCalledWith("178[.]62[.]3[.]223", "ipv4"));
  });

  it("shows an error banner with retry when the search fails", async () => {
    vi.mocked(api.searchIocs).mockRejectedValue(new Error("boom"));
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "bad");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("Unable to search IOC database")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("does not fire a request for a blank query", async () => {
    const user = userEvent.setup();
    renderPage();

    await user.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(api.searchIocs).not.toHaveBeenCalled());
  });
});