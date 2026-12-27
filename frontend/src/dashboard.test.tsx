import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { App } from "./App";
import { State, words } from "./components/ui";
import { session } from "./services/api";

const me = (role: string) => ({
  user_id: `acme-${role}`,
  display_name: "Test person",
  tenant_id: "acme",
  tenant_name: "Acme",
  roles: [role],
  permissions: [],
});
const approval = {
  id: "a1",
  requested_by: "acme-operator",
  tool: "send_email",
  masked_arguments: { to: "[EMAIL]" },
  masked_request: "Send it",
  reasons: ["High risk"],
  risk: "high",
  status: "pending",
  decided_by: null,
  decision_note: "",
  created_at: "2026-01-01T00:00:00Z",
  expires_at: "2026-01-01T01:00:00Z",
};

/** Answers by path. Anything not listed fails, as an unknown route would. */
function backend(routes: Record<string, unknown>) {
  const calls = vi.fn(async (path: string, _init?: RequestInit) => {
    const body = routes[path];
    return body === undefined
      ? Response.json({ error: { message: "Invalid API key", request_id: "r-1" } }, { status: 401 })
      : Response.json(body);
  });
  vi.stubGlobal("fetch", calls);
  return calls;
}

function open(path = "/") {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  session.clear();
  vi.unstubAllGlobals();
});

test("a refused key is explained and not kept", async () => {
  backend({});
  open();
  fireEvent.change(screen.getByLabelText(/API key/), { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Invalid API key");
  expect(session.get()).toBeNull();
});

test("members see only the pages they may use", async () => {
  session.set("k");
  backend({ "/api/me": me("member") });
  open();
  expect(await screen.findByRole("heading", { name: "Attack simulation" })).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Audit logs" })).toBeNull();
});

test("the browser tab names the page, and no page after signing out", async () => {
  session.set("k");
  backend({ "/api/me": me("approver"), "/api/approvals": [], "/api/tools": [] });
  open("/approvals");
  await waitFor(() => expect(document.title).toBe("Approval queue · VigilPrompt"));
  fireEvent.click(screen.getByRole("link", { name: "Tool authorization" }));
  await waitFor(() => expect(document.title).toBe("Tool authorization · VigilPrompt"));
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await waitFor(() => expect(document.title).toBe("VigilPrompt"));
});

test("nobody is offered a decision on their own request", async () => {
  session.set("k");
  backend({ "/api/me": me("operator"), "/api/approvals": [approval] });
  open("/approvals");
  expect(await screen.findByText(/Someone else has to decide/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Approve once" })).toBeNull();
});

test("an approver's decision is sent to the backend", async () => {
  session.set("k");
  const calls = backend({
    "/api/me": me("approver"),
    "/api/approvals": [approval],
    "/api/approvals/a1/decision": { status: "rejected" },
  });
  open("/approvals");
  fireEvent.click(await screen.findByRole("button", { name: "Reject" }));
  await waitFor(() => {
    const call = calls.mock.calls.find(([path]) => path.endsWith("/decision"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ approve: false, note: "" });
  });
});

test("content from events is shown as text and never as markup", async () => {
  session.set("k");
  const attack = "<img src=x onerror=alert(1)>";
  backend({ "/api/me": me("approver"), "/api/approvals": [{ ...approval, masked_request: attack }] });
  open("/approvals");
  expect(await screen.findByText(attack)).toBeTruthy();
  expect(document.querySelector("img[src=x]")).toBeNull();
});

test("states are named in words", () => {
  render(<State value="require_approval" />);
  expect(screen.getByText("Needs approval")).toBeTruthy();
  expect(words("CREDIT_CARD")).toBe("Credit card");
});
