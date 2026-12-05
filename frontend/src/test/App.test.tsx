import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../api/client";
import { ActionBadge, RepeatBadge } from "../components/Badges";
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
});
