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
import { SettingsPage } from "../pages/SettingsPage";

const { mockUseAuth, defaultAuthState } = vi.hoisted(() => {
  const defaultAuth = () => ({
    loading: false,
    status: {
      setup_required: false,
      local_login_enabled: true,
      oidc_enabled: true,
      oidc_display_name: "Authentik SSO",
    },
    user: null as { id: number; username: string; role: "admin" | "viewer"; auth_source: string } | null,
    isAdmin: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
  return {
    defaultAuthState: defaultAuth,
    mockUseAuth: vi.fn(defaultAuth),
  };
});

vi.mock("../hooks/useAuth", () => ({
  useAuth: mockUseAuth,
}));

describe("ZeroGate Frontend Components", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    mockUseAuth.mockImplementation(defaultAuthState);
    document.cookie = "zerogate_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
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

  it("injects X-CSRF-Token from zerogate_csrf cookie on mutating apiFetch requests", async () => {
    document.cookie = "zerogate_csrf=ephemeral-csrf-test-val; path=/";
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

  it("renders Web UI Access tab in SettingsPage with lockout warning and submits selection", async () => {
    mockUseAuth.mockReturnValue({
      ...defaultAuthState(),
      user: { id: 1, username: "admin", role: "admin", auth_source: "local" },
      isAdmin: true,
    });

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/users") || url.endsWith("/sessions")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/mdns/interfaces")) {
        return new Response(
          JSON.stringify([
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
          ]),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (url.endsWith("/settings/web-ui") && method === "GET") {
        return new Response(
          JSON.stringify({
            bind_all: true,
            interfaces: [],
            allow_loopback: true,
            port: 8080,
            env_host: "0.0.0.0",
            managed_by_server: true,
            active_bindings: ["0.0.0.0:8080"],
            active_interfaces: ["*"],
            warnings: [],
            current_request_ip: "192.168.10.2",
            current_request_interface: "eth0",
            rebind_scheduled: false,
            restart_required: false,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (url.endsWith("/settings/web-ui") && method === "PUT") {
        const body = JSON.parse(String(init?.body || "{}"));
        return new Response(
          JSON.stringify({
            bind_all: body.bind_all,
            interfaces: body.interfaces,
            allow_loopback: body.allow_loopback,
            port: 8080,
            env_host: "0.0.0.0",
            managed_by_server: true,
            active_bindings: ["0.0.0.0:8080"],
            active_interfaces: ["*"],
            warnings: [],
            current_request_ip: "192.168.10.2",
            current_request_interface: "eth0",
            rebind_scheduled: true,
            restart_required: false,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <SettingsPage />
      </QueryClientProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: "Web UI Access" }));

    await waitFor(() => expect(screen.getByText("0.0.0.0:8080")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Specific Interface\(s\) Only/i }));

    await waitFor(() => expect(screen.getByText("Current connection")).toBeInTheDocument());
    fireEvent.click(screen.getByLabelText(/eth1/i));

    expect(screen.getByText(/Lockout Warning: You are currently connected via/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Save & Apply Interface Binding/i }));

    await waitFor(() =>
      expect(
        screen.getByText(/Web UI interface settings saved\. Rebinding HTTP listeners now/i)
      ).toBeInTheDocument()
    );

    const putCall = fetchMock.mock.calls.find(
      ([url, init]) =>
        typeof url === "string" &&
        url.endsWith("/settings/web-ui") &&
        (init?.method || "").toUpperCase() === "PUT"
    );
    expect(putCall).toBeDefined();
    expect(JSON.parse(String(putCall?.[1]?.body || "{}"))).toEqual({
      bind_all: false,
      interfaces: ["eth1"],
      allow_loopback: true,
    });
  });

  it("renders RuleModal with Last match checkbox instead of manual priority and submits", async () => {
    const onClose = vi.fn();
    const onSave = vi.fn().mockResolvedValue(undefined);

    render(
      <RuleModal
        open={true}
        interfaces={[]}
        discoveredServices={["_airplay._tcp"]}
        onClose={onClose}
        onSave={onSave}
      />
    );

    expect(screen.queryByText(/^Priority$/i)).not.toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Allow AirPrint IoT to LAN"), {
      target: { value: "Broad AirPlay Rule" },
    });
    const lastMatchCheckbox = screen.getByRole("checkbox", { name: /Last match/i });
    expect(lastMatchCheckbox).not.toBeChecked();
    fireEvent.click(lastMatchCheckbox);
    expect(lastMatchCheckbox).toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: "Create Rule" }));

    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    const [payload] = onSave.mock.calls[0];
    expect(payload.name).toBe("Broad AirPlay Rule");
    expect(payload.last_match).toBe(true);
    expect(payload.priority).toBeUndefined();
  });
});
