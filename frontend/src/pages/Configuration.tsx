import { useQuery } from "@tanstack/react-query";
import { Card, ErrorNote, Facts, Loading, PageHeader, Table, words } from "../components/ui";
import { get } from "../services/api";
import type { Configuration } from "../types/api";

export function ConfigurationPage() {
  const { data, error } = useQuery({
    queryKey: ["config"],
    queryFn: () => get<Configuration>("/api/config"),
  });
  return (
    <>
      <PageHeader title="System configuration">
        The settings this server runs with. They come from environment variables and cannot be
        changed here.
      </PageHeader>
      <ErrorNote error={error} />
      {!data && !error && <Loading />}
      {data && (
        <div className="grid items-start gap-6 lg:grid-cols-2">
          <Card title="Server">
            <Facts
              items={[
                ["Version", data.version],
                ["Environment", words(data.environment)],
                ["Database", data.database],
                ["Model provider", data.provider.name],
                ["Model", data.provider.name.startsWith("demo") ? "Scripted demo model" : data.provider.model],
                ["Tokens can be reversed", data.reversible_tokens ? "Yes, by administrators" : "No"],
                ["Signing secret", data.development_secret ? "Development default, change it" : "Set"],
              ]}
            />
          </Card>
          <Card title="Detection layers">
            <Facts
              items={[
                ...Object.entries(data.detection_layers).map(
                  ([name, state]): [string, string] => [words(name), words(state)],
                ),
                ["Name recognition", words(data.name_recognition)],
              ]}
            />
          </Card>
          <Card title="Limits">
            <Facts
              items={Object.entries(data.limits).map(([name, value]) => [
                words(name),
                value.toLocaleString(),
              ])}
            />
          </Card>
          <Card title="Roles">
            <Table head={["Role", "May use tools that"]}>
              {Object.entries(data.roles).map(([role, operations]) => (
                <tr key={role}>
                  <td className="font-medium">{words(role)}</td>
                  <td>{operations.map((item) => item.toLowerCase()).join(", ") || "Nothing"}</td>
                </tr>
              ))}
            </Table>
          </Card>
        </div>
      )}
    </>
  );
}
