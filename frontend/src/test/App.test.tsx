import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../api/client";
import { ActionBadge, RepeatBadge } from "../components/Badges";
import { RepeaterManager } from "../components/RepeaterManager";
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

  it("renders configured interface repeaters with VLAN badges", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify([
          {
            id: 1,
            name: "IoT <-> LAN",
            description: "Bridge IoT printers",
            source_interface: "eth1",
            target_interface: "eth0",
            bidirectional: true,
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

    await waitFor(() => expect(screen.getByText("1 active")).toBeInTheDocument());
    expect(screen.getByText("IoT <-> LAN")).toBeInTheDocument();
    expect(screen.getByText("eth1 (VLAN 20)")).toBeInTheDocument();
    expect(screen.getByText("eth0 (VLAN 10)")).toBeInTheDocument();
  });
});
