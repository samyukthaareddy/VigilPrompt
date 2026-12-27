import { useQuery } from "@tanstack/react-query";
import { get, session } from "../services/api";
import type { Me } from "../types/api";

export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: () => get<Me>("/api/me"),
    enabled: Boolean(session.get()),
    staleTime: Infinity,
  });
}

/** Hides controls a role cannot use. The backend checks every request on its own. */
export function useHasRole(...roles: string[]): boolean {
  const me = useMe();
  return me.data?.roles.some((role) => roles.includes(role)) ?? false;
}
