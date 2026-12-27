import { useQuery } from "@tanstack/react-query";
import { BarList } from "../components/charts";
import { Card, ErrorNote, Loading, PageHeader, Table, words } from "../components/ui";
import { useEvents, useOverview } from "../hooks/useOverview";
import { get } from "../services/api";
import type { Configuration } from "../types/api";
import { EventList } from "./Events";

const INSTRUCTS = ["trusted_system", "developer", "user"];

interface StoredDocument {
  id: string;
  title: string;
  source: string;
  classification: string;
}

export function SourcesPage() {
  const config = useQuery({ queryKey: ["config"], queryFn: () => get<Configuration>("/api/config") });
  const overview = useOverview(168);
  const inspected = useEvents({ event_type: "inspection", limit: 100 }, 15_000);
  const external = inspected.data?.items.filter((event) => event.source !== "user_message");
  const documents = useQuery({
    queryKey: ["documents"],
    queryFn: () => get<StoredDocument[]>("/api/documents"),
  });
  return (
    <>
      <PageHeader title="Indirect injection analysis">
        Documents, web pages and tool results can carry hidden orders. Trust follows from where
        content came from, and no text, title or metadata can raise it.
      </PageHeader>
      <ErrorNote error={config.error ?? overview.error ?? documents.error} />
      <div className="mb-6">
        <Card title="Latest external content">
          {external ? <EventList events={external.slice(0, 15)} /> : <Loading />}
        </Card>
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Trust by source">
          {config.data ? (
            <Table head={["Source", "Trust level", "May give instructions"]}>
              {Object.entries(config.data.sources).map(([source, trust]) => (
                <tr key={source}>
                  <td className="font-medium">{words(source)}</td>
                  <td>{words(trust)}</td>
                  <td>{INSTRUCTS.includes(trust) ? "Yes" : "No, data only"}</td>
                </tr>
              ))}
            </Table>
          ) : (
            <Loading />
          )}
        </Card>
        <div className="min-w-0 space-y-6">
          <Card title="Content inspected, last 7 days">
            {overview.data ? <BarList data={overview.data.by_source} /> : <Loading />}
          </Card>
          <Card title="Stored documents you may read">
            {documents.data ? (
              <Table head={["Id", "Title", "Source", "Classification"]}>
                {documents.data.map((item) => (
                  <tr key={item.id}>
                    <td className="font-medium whitespace-nowrap">{item.id}</td>
                    <td>{item.title}</td>
                    <td>{words(item.source)}</td>
                    <td>{words(item.classification)}</td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Loading />
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
