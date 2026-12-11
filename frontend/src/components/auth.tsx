"use client";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, sessionCall, setSession } from "@/lib/api";

export type Account = { id: string; email: string; display_name?: string; mfa_enabled?: boolean;
  memberships: { org_id: string; role: string; org_name?: string }[] };
type AuthState = { ready: boolean; account: Account | null; role: string | null; refreshAccount: () => Promise<void>;
  signOut: () => Promise<void> };
const AuthCtx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [account, setAccount] = useState<Account | null>(null);

  const refreshAccount = useCallback(async () => {
    try {
      const acct = await api<Account>("/v1/account", { org: false });
      setSession(undefined, acct.memberships[0]?.org_id ?? null);
      setAccount(acct);
    } catch {
      setAccount(null);
    }
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const s = await sessionCall<{ access_token: string }>("refresh");
        setSession(s.access_token);
        await refreshAccount();
      } catch {
        setSession(null, null);
      } finally {
        setReady(true);
      }
    })();
  }, [refreshAccount]);

  const signOut = useCallback(async () => {
    await sessionCall("logout").catch(() => null);
    setSession(null, null);
    setAccount(null);
  }, []);

  return <AuthCtx.Provider value={{ ready, account, role: account?.memberships[0]?.role ?? null, refreshAccount, signOut }}>
    {children}</AuthCtx.Provider>;
}

export function useAuth(): AuthState {
  const c = useContext(AuthCtx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}
