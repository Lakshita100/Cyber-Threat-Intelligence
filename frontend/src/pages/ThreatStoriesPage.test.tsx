import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import ThreatStoriesPage from "./ThreatStoriesPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    fetchThreatStories: vi.fn(),
  };
});

const STORY: api.ThreatStory = {
  id: 1,
  title: "Investigation involving evil.example",
  status: "ACTIVE",
  first_seen: "2026-08-14T00:00:00+00:00",
  last_seen: "2026-08-15T00:00:00+00:00",
  overall_risk: 74,
  overall_confidence: 55,
  created_at: "2026-08-14T00:00:00+00:00",
  updated_at: "2026-08-15T00:00:00+00:00",
  finding_count: 4,
  entity_count: 2,
  source_count: 2,
};

function renderPage() {
  return render(
    <MemoryRouter>
      <ThreatStoriesPage />
    </MemoryRouter>,
  );
}

describe("ThreatStoriesPage", () => {
  beforeEach(() => {
    vi.mocked(api.fetchThreatStories).mockReset();
  });

  it("renders the story list after loading", async () => {
    vi.mocked(api.fetchThreatStories).mockResolvedValue({ count: 1, items: [STORY] });
    renderPage();
    expect(await screen.findByText("Investigation involving evil.example")).toBeInTheDocument();
    expect(screen.getByText("74")).toBeInTheDocument();
    expect(screen.getByText("ACTIVE")).toBeInTheDocument();
  });

  it("renders an honest empty state when there are no stories", async () => {
    vi.mocked(api.fetchThreatStories).mockResolvedValue({ count: 0, items: [] });
    renderPage();
    expect(await screen.findByText("No threat stories yet")).toBeInTheDocument();
  });

  it("renders an error banner when the API fails", async () => {
    vi.mocked(api.fetchThreatStories).mockRejectedValue(new Error("api down"));
    renderPage();
    expect(await screen.findByText("Error: api down")).toBeInTheDocument();
  });

  it("never renders raw JS objects as [object Object]", async () => {
    vi.mocked(api.fetchThreatStories).mockResolvedValue({ count: 1, items: [STORY] });
    renderPage();
    await screen.findByText("Investigation involving evil.example");
    expect(document.body.textContent).not.toContain("[object Object]");
  });
});