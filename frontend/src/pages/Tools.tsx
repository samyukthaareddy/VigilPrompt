import { useQuery } from "@tanstack/react-query";
import { Card, ErrorNote, Loading, PageHeader, State, Table, words } from "../components/ui";
import { useHasRole } from "../hooks/useMe";
import { useEvents } from "../hooks/useOverview";
import { get } from "../services/api";
import type { Tool } from "../types/api";
import { EventList } from "./Events";

function RecentDecisions() {
  const { data, error } = useEvents({ event_type: "authorization", limit: 25 }, 5_000);
  return (
    <Card title="Latest decisions">
      <ErrorNote error={error} />
      {data ? <EventList events={data.items} /> : !error && <Loading />}
    </Card>
  );
}

function access(tool: Tool): string {
  if (!tool.enabled) return "Turned off by policy";
  if (!tool.tenant_allowed) return "Not allowed for your organization";
  if (!tool.you_may_use) return "Not allowed for your role";
  return "Allowed when your request asks for it";
}

export function ToolsPage() {
  const staff = useHasRole("admin", "analyst");
  const { data, error } = useQuery({ queryKey: ["tools"], queryFn: () => get<Tool[]>("/api/tools") });
  return (
    <>
      <PageHeader title="Agent tool authorization">
        A model can only propose a call. Your role, your organization, the policy and the words of
        your request decide whether it runs. Built-in tools are simulated.
      </PageHeader>
      <div className="space-y-6">
        {staff && <RecentDecisions />}
        <Card title="Registered tools">
          <ErrorNote error={error} />
          {!data && !error && <Loading />}
          {data && (
            <Table head={["Tool", "Operation", "Risk", "Access", "Runs in"]}>
              {data.map((tool) => (
                <tr key={tool.name}>
                  <td>
                    <span className="font-medium">{tool.name}</span>
                    <span className="text-muted block">{tool.description}</span>
                  </td>
                  <td>{words(tool.operation)}</td>
                  <td>
                    <State value={tool.risk} />
                  </td>
                  <td>{access(tool)}</td>
                  <td>{tool.external ? "Your application" : "Simulation"}</td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
