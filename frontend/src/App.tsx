import { useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ClipboardCheck,
  Database,
  FileLock,
  Files,
  FlaskConical,
  Gauge,
  LogOut,
  Menu,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  Siren,
  Swords,
  UserLock,
  Wrench,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useState, type ReactElement } from "react";
import { NavLink, Route, Routes } from "react-router";
import { Button, Empty, ErrorNote, Loading } from "./components/ui";
import { useMe } from "./hooks/useMe";
import { ApprovalsPage } from "./pages/Approvals";
import { AuditPage } from "./pages/Audit";
import { ConfigurationPage } from "./pages/Configuration";
import { DlpPage } from "./pages/Dlp";
import { EvaluationPage } from "./pages/Evaluation";
import { EventsPage } from "./pages/Events";
import { InjectionPage } from "./pages/Injection";
import { LabPage } from "./pages/Lab";
import { LivePage } from "./pages/Live";
import { OverviewPage } from "./pages/Overview";
import { PiiPage } from "./pages/Pii";
import { PoliciesPage } from "./pages/Policies";
import { SignIn } from "./pages/SignIn";
import { SimulationPage } from "./pages/Simulation";
import { SourcesPage } from "./pages/Sources";
import { ToolsPage } from "./pages/Tools";
import { session } from "./services/api";

interface Page {
  path: string;
  label: string;
  icon: LucideIcon;
  element: ReactElement;
  /** Open to members. Every other page needs the analyst or admin role. */
  everyone?: boolean;
}

const GROUPS: { title: string; pages: Page[] }[] = [
  {
    title: "Monitor",
    pages: [
      { path: "/", label: "Security overview", icon: Gauge, element: <OverviewPage /> },
      { path: "/live", label: "Live threat monitor", icon: Activity, element: <LivePage /> },
      { path: "/injection", label: "Prompt injection", icon: ShieldAlert, element: <InjectionPage /> },
      { path: "/indirect", label: "Indirect injection", icon: Database, element: <SourcesPage /> },
      { path: "/pii", label: "PII detection", icon: UserLock, element: <PiiPage /> },
      { path: "/events", label: "Event explorer", icon: Search, element: <EventsPage /> },
    ],
  },
  {
    title: "Control",
    pages: [
      { path: "/tools", label: "Tool authorization", icon: Wrench, element: <ToolsPage />, everyone: true },
      { path: "/dlp", label: "DLP policy manager", icon: FileLock, element: <DlpPage /> },
      { path: "/policies", label: "Policy management", icon: Files, element: <PoliciesPage /> },
      { path: "/approvals", label: "Approval queue", icon: ClipboardCheck, element: <ApprovalsPage />, everyone: true },
      { path: "/audit", label: "Audit logs", icon: ScrollText, element: <AuditPage /> },
    ],
  },
  {
    title: "Test",
    pages: [
      { path: "/simulation", label: "Attack simulation", icon: Siren, element: <SimulationPage />, everyone: true },
      { path: "/lab", label: "Testing lab", icon: Swords, element: <LabPage />, everyone: true },
      { path: "/evaluation", label: "Evaluation results", icon: FlaskConical, element: <EvaluationPage /> },
    ],
  },
  {
    title: "System",
    pages: [
      { path: "/configuration", label: "Configuration", icon: Settings, element: <ConfigurationPage /> },
    ],
  },
];

/** Names the page in the browser tab, so that several open tabs can be told apart. */
function Titled({ title, children }: { title: string; children: ReactElement }) {
  useEffect(() => {
    document.title = `${title} · VigilPrompt`;
    return () => {
      document.title = "VigilPrompt";
    };
  }, [title]);
  return children;
}

export function App() {
  const client = useQueryClient();
  const [signedIn, setSignedIn] = useState(Boolean(session.get()));
  const [open, setOpen] = useState(false);
  const me = useMe();

  const signOut = () => {
    session.clear();
    client.clear();
    setSignedIn(false);
  };

  if (!signedIn) return <SignIn onDone={() => setSignedIn(true)} />;
  if (me.isPending) return <main className="p-8"><Loading /></main>;
  if (!me.data) {
    return (
      <main className="mx-auto max-w-md space-y-4 p-8">
        <ErrorNote error={me.error} />
        <Button variant="secondary" onClick={() => void me.refetch()}>Try again</Button>{" "}
        <Button variant="secondary" onClick={signOut}>Use another key</Button>
      </main>
    );
  }

  const staff = me.data.roles.some((role) => role === "admin" || role === "analyst");
  const allowed = GROUPS.map((group) => ({
    ...group,
    pages: group.pages.filter((page) => staff || page.everyone),
  })).filter((group) => group.pages.length);
  const pages = allowed.flatMap((group) => group.pages);

  return (
    <div className="lg:grid lg:min-h-screen lg:grid-cols-[15rem_minmax(0,1fr)]">
      <aside className="border-line bg-surface border-b lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between p-4">
          <span className="flex items-center gap-2 text-base font-semibold">
            <img src="/favicon.svg" alt="" className="size-6" /> VigilPrompt
          </span>
          <button
            type="button"
            className="p-2 lg:hidden"
            aria-expanded={open}
            aria-controls="navigation"
            aria-label="Menu"
            onClick={() => setOpen(!open)}
          >
            <Menu className="size-5" />
          </button>
        </div>
        <nav id="navigation" aria-label="Pages" className={`${open ? "block" : "hidden"} px-2 pb-4 lg:block`}>
          {allowed.map((group) => (
            <div key={group.title} className="mb-4">
              <p className="text-muted px-3 pb-1 text-xs">{group.title}</p>
              {group.pages.map(({ path, label, icon: Icon }) => (
                <NavLink
                  key={path}
                  to={path}
                  end
                  onClick={() => setOpen(false)}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-md px-3 py-2 ${isActive ? "bg-sunken font-medium" : "hover:bg-sunken"}`
                  }
                >
                  <Icon aria-hidden className="text-muted size-4 shrink-0" /> {label}
                </NavLink>
              ))}
            </div>
          ))}
          <div className="border-line mx-3 border-t pt-4">
            <p className="font-medium">{me.data.display_name}</p>
            <p className="text-muted">
              {me.data.tenant_name}, {me.data.roles.join(", ")}
            </p>
            <button type="button" onClick={signOut} className="text-accent mt-2 flex items-center gap-2 py-1">
              <LogOut aria-hidden className="size-4" /> Sign out
            </button>
          </div>
        </nav>
      </aside>
      <main className="mx-auto w-full max-w-6xl p-4 sm:p-8">
        <Routes>
          {pages.map((page) => (
            <Route key={page.path} path={page.path} element={<Titled title={page.label}>{page.element}</Titled>} />
          ))}
          {/* Members have no overview, so they start with the simulation. */}
          <Route
            path="*"
            element={
              staff ? (
                <Titled title="Page not found"><Empty>This page does not exist.</Empty></Titled>
              ) : (
                <Titled title="Attack simulation"><SimulationPage /></Titled>
              )
            }
          />
        </Routes>
      </main>
    </div>
  );
}
