import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import IocSearchPage from "./IocSearchPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    searchIocs: vi.fn(),
  };
});

function renderPage() {
  return render(
    <MemoryRouter>
      <IocSearchPage />
    </MemoryRouter>,
  );
}

describe("IocSearchPage", () => {
  beforeEach(() => {
    vi.mocked(api.searchIocs).mockReset();
  });

  it("renders the search form", () => {
    renderPage();
    expect(
      screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9, CVE-2024-1234/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Search" })).toBeInTheDocument();
  });

  it("shows an empty state when no matches are found", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({ count: 0, items: [] });
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "192.0.2.1");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("No matches")).toBeInTheDocument();
  });

  it("renders matching findings in a table", async () => {
    vi.mocked(api.searchIocs).mockResolvedValue({
      count: 1,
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

    expect(await screen.findByText("CVE-2024-1234")).toBeInTheDocument();
    expect(screen.getByText("1 matching finding(s)")).toBeInTheDocument();
  });

  it("shows an error banner when the search fails", async () => {
    vi.mocked(api.searchIocs).mockRejectedValue(new Error("boom"));
    const user = userEvent.setup();
    renderPage();

    await user.type(screen.getByPlaceholderText(/e\.g\. 9\.9\.9\.9/), "bad");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("Error: boom")).toBeInTheDocument();
  });

  it("does not fire a request for a blank query", async () => {
    const user = userEvent.setup();
    renderPage();

    await user.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(api.searchIocs).not.toHaveBeenCalled());
  });
});