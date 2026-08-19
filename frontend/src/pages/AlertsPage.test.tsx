import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import AlertsPage from "./AlertsPage";
import * as api from "../api";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof api>();
  return {
    ...actual,
    fetchAlerts: vi.fn(),
    fetchUnresolvedAlerts: vi.fn(),
    updateAlertStatus: vi.fn(),
  };
});

function renderPage() {
  return render(
    <MemoryRouter>
      <AlertsPage />
    </MemoryRouter>,
  );
}

describe("AlertsPage", () => {
  beforeEach(() => {
    vi.mocked(api.fetchAlerts).mockReset();
    vi.mocked(api.fetchUnresolvedAlerts).mockReset();
    vi.mocked(api.updateAlertStatus).mockReset();
  });

  it("shows an empty state when there are no alerts", async () => {
    vi.mocked(api.fetchAlerts).mockResolvedValue({ count: 0, items: [] });
    vi.mocked(api.fetchUnresolvedAlerts).mockResolvedValue({ count: 0 });
    renderPage();

    expect(await screen.findByText("No alerts")).toBeInTheDocument();
  });

  it("renders alert rows with status and severity", async () => {
    const alert = {
      id: 1,
      finding_id: 1,
      title: "cve:CVE-2024-1234",
      indicator_type: "cve",
      indicator_value: "CVE-2024-1234",
      severity: "high",
      reason: "high severity",
      source_name: "darknet_paste",
      status: "NEW",
      created_at: "2026-08-14T00:00:00+00:00",
      resolved_at: null,
    };
    vi.mocked(api.fetchAlerts).mockResolvedValue({ count: 1, items: [alert] });
    vi.mocked(api.fetchUnresolvedAlerts).mockResolvedValue({ count: 1 });
    renderPage();

    expect(await screen.findByText("cve:CVE-2024-1234")).toBeInTheDocument();
    expect(screen.getByText("NEW")).toBeInTheDocument();
    expect(screen.getByText("1 total alert(s) · 1 unresolved (derived from critical/high findings)")).toBeInTheDocument();
  });

  it("shows an error banner when loading fails", async () => {
    vi.mocked(api.fetchAlerts).mockRejectedValue(new Error("db down"));
    vi.mocked(api.fetchUnresolvedAlerts).mockResolvedValue({ count: 0 });
    renderPage();

    expect(await screen.findByText("Error: db down")).toBeInTheDocument();
  });
});