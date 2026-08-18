import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import ThreatFeedPage from "./ThreatFeedPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    fetchThreats: vi.fn(),
    fetchThreat: vi.fn(),
  };
});

const EVENT = {
  event_id: "evt-1",
  source_name: "darknet_paste",
  source_type: "darknet",
  source_url: null,
  record_id: null,
  title: "CVE-2024-1234",
  description: "A sample event",
  severity: "high",
  created_at: "2026-08-14T00:00:00+00:00",
  indicator_count: 1,
  indicators: [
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
      enrichment: {},
      risk_score: 0.9,
      severity: "high",
      created_at: "2026-08-14T00:00:00+00:00",
    },
  ],
};

function renderPage() {
  return render(
    <MemoryRouter>
      <ThreatFeedPage />
    </MemoryRouter>,
  );
}

describe("ThreatFeedPage", () => {
  beforeEach(() => {
    vi.mocked(api.fetchThreats).mockReset();
    vi.mocked(api.fetchThreat).mockReset();
  });

  it("shows an empty state when there are no events", async () => {
    vi.mocked(api.fetchThreats).mockResolvedValue({ count: 0, items: [] });
    renderPage();

    expect(await screen.findByText("No threat events")).toBeInTheDocument();
  });

  it("renders threat event cards", async () => {
    vi.mocked(api.fetchThreats).mockResolvedValue({ count: 1, items: [EVENT] });
    renderPage();

    expect(await screen.findByText("CVE-2024-1234")).toBeInTheDocument();
    expect(screen.getByText("darknet_paste")).toBeInTheDocument();
    expect(screen.getByText("1 indicators")).toBeInTheDocument();
  });

  it("filters results by severity via the dropdown", async () => {
    vi.mocked(api.fetchThreats).mockResolvedValue({ count: 1, items: [EVENT] });
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("CVE-2024-1234");

    await user.selectOptions(screen.getByLabelText("Severity filter"), "critical");

    expect(api.fetchThreats).toHaveBeenCalledWith(
      expect.objectContaining({ severity: "critical", source_type: undefined }),
    );
  });

  it("shows an error banner when loading fails", async () => {
    vi.mocked(api.fetchThreats).mockRejectedValue(new Error("network"));
    renderPage();

    expect(await screen.findByText("Error: network")).toBeInTheDocument();
  });
});