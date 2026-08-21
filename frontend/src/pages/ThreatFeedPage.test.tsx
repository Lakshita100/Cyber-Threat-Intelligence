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
    fetchThreatFeed: vi.fn(),
    fetchThreat: vi.fn(),
    fetchGraphStories: vi.fn(),
    fetchInvestigationsV2: vi.fn(),
  };
});

const FEED_RESPONSE: api.ThreatFeedResponse = {
  stories: { count: 0, items: [] },
  events: {
    count: 1,
    items: [
      {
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
      },
    ],
  },
  statistics: {
    total_events: 1,
    total_stories: 0,
    critical_high_count: 1,
    last_updated: "2026-08-14T00:00:00+00:00",
  },
};

const GRAPH_STORIES_RESPONSE: api.GraphStoryListPage = {
  stories: [],
  total: 0,
  generated_at: "2026-08-14T00:00:00+00:00",
  data_source: { neo4j: true, postgresql: false, nvd: true },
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
    vi.mocked(api.fetchThreatFeed).mockReset();
    vi.mocked(api.fetchThreat).mockReset();
    vi.mocked(api.fetchGraphStories).mockReset();
    vi.mocked(api.fetchGraphStories).mockResolvedValue(GRAPH_STORIES_RESPONSE);
    vi.mocked(api.fetchInvestigationsV2).mockReset();
    vi.mocked(api.fetchInvestigationsV2).mockResolvedValue({ items: [], count: 0, generated_at: "" });
  });

  it("shows an empty state when there are no events", async () => {
    vi.mocked(api.fetchThreatFeed).mockResolvedValue({
      stories: { count: 0, items: [] },
      events: { count: 0, items: [] },
      statistics: { total_events: 0, total_stories: 0, critical_high_count: 0, last_updated: null },
    });
    renderPage();

    expect(await screen.findByText("No threat events")).toBeInTheDocument();
  });

  it("renders threat event cards", async () => {
    vi.mocked(api.fetchThreatFeed).mockResolvedValue(FEED_RESPONSE);
    renderPage();

    expect(await screen.findByText("CVE-2024-1234")).toBeInTheDocument();
    expect(screen.getByText("darknet_paste")).toBeInTheDocument();
    expect(screen.getByText("1 indicators")).toBeInTheDocument();
  });

  it("shows statistics from the feed response", async () => {
    vi.mocked(api.fetchThreatFeed).mockResolvedValue(FEED_RESPONSE);
    renderPage();

    expect(await screen.findByText("threat events")).toBeInTheDocument();
    expect(screen.getByText("graph-derived stories")).toBeInTheDocument();
  });

  it("filters results by severity via the dropdown", async () => {
    vi.mocked(api.fetchThreatFeed).mockResolvedValue(FEED_RESPONSE);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("CVE-2024-1234");

    await user.selectOptions(screen.getByLabelText("Severity filter"), "critical");

    expect(api.fetchThreatFeed).toHaveBeenCalledWith(
      expect.objectContaining({ severity: "critical", source_type: undefined }),
    );
  });

  it("shows an error banner when loading fails", async () => {
    vi.mocked(api.fetchThreatFeed).mockRejectedValue(new Error("network"));
    renderPage();

    expect(await screen.findByText("Error: network")).toBeInTheDocument();
  });
});
