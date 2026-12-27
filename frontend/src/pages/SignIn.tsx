import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Button, ErrorNote, Field } from "../components/ui";
import { get, session } from "../services/api";
import type { Me } from "../types/api";

export function SignIn({ onDone }: { onDone: () => void }) {
  const client = useQueryClient();
  const [key, setKey] = useState("");
  const signIn = useMutation({
    mutationFn: async () => {
      session.set(key.trim());
      try {
        return await get<Me>("/api/me");
      } catch (error) {
        session.clear();
        throw error;
      }
    },
    onSuccess: (me) => {
      client.setQueryData(["me"], me);
      onDone();
    },
  });
  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center p-6">
      <h1 className="text-2xl font-semibold">VigilPrompt</h1>
      <p className="text-muted mt-1 mb-6">Security gateway for LLM applications and agents</p>
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          signIn.mutate();
        }}
      >
        <Field
          label="API key"
          hint="The seed script writes demo keys to var/dev-keys.json. The key stays in this tab and is forgotten when you close it."
        >
          <input
            className="control"
            type="password"
            autoComplete="off"
            required
            value={key}
            onChange={(event) => setKey(event.target.value)}
          />
        </Field>
        <ErrorNote error={signIn.error} />
        <Button type="submit" className="w-full" disabled={signIn.isPending}>
          {signIn.isPending ? "Signing in" : "Sign in"}
        </Button>
      </form>
    </main>
  );
}
