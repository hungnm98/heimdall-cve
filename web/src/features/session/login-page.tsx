import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, LogIn } from "lucide-react";
import * as React from "react";
import { ApiError, errorMessage } from "@/api/problem";
import { keys, sessionQuery, useLogin } from "@/api/queries";
import { Field } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

function LoginPage() {
  const login = useLogin();
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const failed = login.error instanceof ApiError && login.error.status === 401;
  return (
    <main className="flex min-h-dvh items-center justify-center bg-background px-4">
      <form
        aria-labelledby="login-title"
        className="flex w-full max-w-sm flex-col gap-4 rounded-lg border bg-card p-6 shadow-sm"
        onSubmit={(e) => {
          e.preventDefault();
          login.mutate({ username, password });
        }}
      >
        <h1 id="login-title" className="text-lg font-semibold">
          Sign in to Heimdall
        </h1>
        <Field id="login-username" label="Username">
          <Input autoComplete="username" autoFocus required value={username} onChange={(e) => setUsername(e.target.value)} />
        </Field>
        <Field id="login-password" label="Password">
          <Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        {login.isError ? (
          <p role="alert" className="text-sm font-medium text-destructive">
            {failed ? "Wrong username or password." : errorMessage(login.error)}
          </p>
        ) : null}
        <Button type="submit" disabled={login.isPending}>
          {login.isPending ? <Loader2 aria-hidden className="animate-spin" /> : <LogIn aria-hidden />} Sign in
        </Button>
      </form>
    </main>
  );
}

/** Shows the login page instead of the app while the built-in login is enabled and nobody is logged in. */
export function LoginGate({ children }: { children: React.ReactNode }) {
  const q = useQuery(sessionQuery());
  const qc = useQueryClient();
  // A 401 from any query or mutation means the session ended: re-check it.
  React.useEffect(() => {
    const on401 = (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) void qc.invalidateQueries({ queryKey: keys.session });
    };
    const unQ = qc.getQueryCache().subscribe((e) => e.type === "updated" && e.action.type === "error" && on401(e.action.error));
    const unM = qc.getMutationCache().subscribe((e) => e.type === "updated" && e.action.type === "error" && on401(e.action.error));
    return () => {
      unQ();
      unM();
    };
  }, [qc]);
  if (q.isPending) {
    return (
      <div className="flex min-h-dvh items-center justify-center" aria-busy="true">
        <Loader2 aria-label="Loading" className="size-6 animate-spin text-muted-foreground" />
      </div>
    );
  }
  // An error here (e.g. a server without /session) falls through: each page shows its own errors.
  if (q.data?.auth_enabled && !q.data.username) return <LoginPage />;
  return <>{children}</>;
}
