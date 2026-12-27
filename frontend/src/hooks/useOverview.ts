import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { get } from "../services/api";
import type { EventPage, Overview } from "../types/api";

export const PERIODS: [number, string][] = [
  [24, "Last 24 hours"],
  [168, "Last 7 days"],
  [720, "Last 30 days"],
];

export function useOverview(hours: number) {
  return useQuery({
    queryKey: ["overview", hours],
    queryFn: () => get<Overview>(`/api/security/overview?hours=${hours}`),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });
}

export function useEvents(filters: Record<string, string | number>, refetchInterval?: number) {
  const query = new URLSearchParams(
    Object.entries(filters)
      .filter(([, value]) => value !== "")
      .map(([name, value]) => [name, String(value)]),
  ).toString();
  return useQuery({
    queryKey: ["events", query],
    queryFn: () => get<EventPage>(`/api/security/events?${query}`),
    placeholderData: keepPreviousData,
    refetchInterval,
  });
}
