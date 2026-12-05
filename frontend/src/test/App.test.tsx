import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../api/client";
import type { StreamEvent } from "../api/types";
import { ActionBadge, RepeatBadge } from "../components/Badges";
import { RepeaterManager } from "../components/RepeaterManager";
import { RuleModal } from "../components/RuleModal";
import { mergeStreamEvent } from "../hooks/useLiveStream";
import { LoginPage } from "../pages/LoginPage";

vi.mock("../hooks/useAuth", () => ({
  useAuth: () => ({
    loading: false,
    status: {
      setup_required: false,
      local_login_enabled: true,
      oidc_enabled: true,
      oidc_display_name: "Authentik SSO",
    },
    user: null,
    isAdmin: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  }),
}));

describe("Avahi-UI Frontend Components", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    document.cookie = "avahi_ui_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
  });

  it("renders action and repeat badges cleanly", () => {
    render(
      <div>
        <ActionBadge action="allowed" />
        <ActionBadge action="blocked" />
        <ActionBadge action="logged" />
        <RepeatBadge count={7} />
      </div>
    );
    expect(screen.getByText("ALLOWED")).toBeInTheDocument();
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
    expect(screen.getByText("LOGGED")).toBeInTheDocument();
    expect(screen.getByText("×7")).toBeInTheDocument();
  });

  it("renders both local password form and OIDC SSO button on LoginPage", () => {
    render(
      <MemoryRouter initialEntries={["/login?oidc_error=Access+denied"]}>
        <LoginPage />
      </MemoryRouter>
    );
    expect(screen.getByText("Sign in with Authentik SSO")).toBeInTheDocument();
    expect(screen.getByText("Access denied")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /sign in/i })).toBeInTheDocument();
  });

  it("injects X-CSRF-Token from avahi_ui_csrf cookie on mutating apiFetch requests", async () => {
    document.cookie = "avahi_ui_csrf=ephemeral-csrf-test-val; path=/";
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);

    await apiFetch("/rules", { method: "POST", body: JSON.stringify({ name: "r1" }) });
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    const [, init] = fetchMock.mock.calls[0];
    const headers = init.headers as Headers;
    expect(headers.get("X-CSRF-Token")).toBe("ephemeral-csrf-test-val");
  });

  it("renders RepeaterManager empty state showing repeating disabled by default", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    );
    vi.stubGlobal("fetch", fetchMock);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={qc}>
        <RepeaterManager
          interfaces={[
            {
              name: "eth0",
              index: 2,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 10,
              ipv4_addresses: ["192.168.10.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
            {
              name: "eth1",
              index: 3,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 20,
              ipv4_addresses: ["192.168.20.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
          ]}
        />
      </QueryClientProvider>
    );

    await waitFor(() =>
      expect(screen.getByText("0 active — repeating disabled")).toBeInTheDocument()
    );
    expect(
      screen.getByText(/No interface repeaters configured\. Avahi and the Policy Reflector do not repeat/i)
    ).toBeInTheDocument();
  });

  it("renders configured multi-interface mesh and directional repeaters", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify([
          {
            id: 1,
            name: "Floors Mesh",
            description: "Bridge OG, EG, and UG",
            source_interfaces: ["og", "eg", "ug"],
            target_interfaces: ["og", "eg", "ug"],
            bidirectional: true,
            enabled: true,
            created_at: "2026-12-05T12:00:00Z",
            updated_at: "2026-12-05T12:00:00Z",
          },
          {
            id: 2,
            name: "Floors -> IoT",
            description: "Allow discovery of IoT subnet",
            source_interfaces: ["og", "eg", "ug"],
            target_interfaces: ["iot"],
            bidirectional: false,
            enabled: true,
            created_at: "2026-12-05T12:00:00Z",
            updated_at: "2026-12-05T12:00:00Z",
          },
        ]),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        }
      )
    );
    vi.stubGlobal("fetch", fetchMock);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <QueryClientProvider client={qc}>
        <RepeaterManager
          interfaces={[
            {
              name: "og",
              index: 2,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 10,
              ipv4_addresses: ["10.0.1.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
            {
              name: "eg",
              index: 3,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 20,
              ipv4_addresses: ["10.0.2.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
            {
              name: "ug",
              index: 4,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 30,
              ipv4_addresses: ["10.0.3.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
            {
              name: "iot",
              index: 5,
              operstate: "UP",
              mac: null,
              mtu: 1500,
              multicast: true,
              is_loopback: false,
              vlan_id: 40,
              ipv4_addresses: ["10.0.4.2/24"],
              ipv6_addresses: [],
              is_usable_for_mdns: true,
            },
          ]}
        />
      </QueryClientProvider>
    );

    await waitFor(() => expect(screen.getByText("2 active")).toBeInTheDocument());
    expect(screen.getByText("Floors Mesh")).toBeInTheDocument();
    expect(screen.getByText("Bidirectional (Mesh)")).toBeInTheDocument();
    expect(screen.getByText("Floors -> IoT")).toBeInTheDocument();
    expect(screen.getByText("Directional")).toBeInTheDocument();
    expect(screen.getAllByText("og (VLAN 10)").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("iot (VLAN 40)")).toBeInTheDocument();
  });

  it("coalesces repeated live stream decisions within the burst window", () => {
    const baseEvent: StreamEvent = {
      kind: "rule_decision",
      timestamp: "2026-12-05T13:53:23.000Z",
      action: "allowed",
      rule_name: "Default Policy (ALLOW)",
      src_interface: "ug",
      dst_interfaces: ["eg", "iot", "og"],
      record_name: "ecb5fa899f13.local",
      record_type: "A, AAAA",
    };

    let list: StreamEvent[] = [];
    list = mergeStreamEvent(list, baseEvent);
    list = mergeStreamEvent(list, {
      ...baseEvent,
      timestamp: "2026-12-05T13:53:23.200Z",
    });
    list = mergeStreamEvent(list, {
      ...baseEvent,
      timestamp: "2026-12-05T13:53:23.400Z",
    });
    list = mergeStreamEvent(list, {
      ...baseEvent,
      timestamp: "2026-12-05T13:53:23.600Z",
      record_name: "other-host.local",
    });

    expect(list).toHaveLength(2);
    expect(list[0].record_name).toBe("other-host.local");
    expect(list[0].repeat_count).toBe(1);
    expect(list[1].record_name).toBe("ecb5fa899f13.local");
    expect(list[1].repeat_count).toBe(3);
  });

  it("renders RuleModal with mobile-safe viewport bounds, locks body scroll, and closes on Escape", () => {
    const onClose = vi.fn();
    const onSave = vi.fn().mockResolvedValue(undefined);

    const { unmount } = render(
      <RuleModal
        open={true}
        interfaces={[]}
        discoveredServices={["_airplay._tcp"]}
        onClose={onClose}
        onSave={onSave}
      />
    );

    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog.firstElementChild?.className).toContain("max-h-[92dvh]");
    expect(dialog.querySelector(".overflow-y-auto")).not.toBeNull();
    expect(document.body.style.overflow).toBe("hidden");

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);

    unmount();
    expect(document.body.style.overflow).toBe("");
  });
});
