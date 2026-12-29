import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import type { ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";

import * as api from "./api";
import { ApiError } from "./api";

type AuthStatus = "checking" | "authenticated" | "unauthenticated" | "error";
type AuthUser = { id: string; email: string };

interface AuthContextValue {
  status: AuthStatus;
  authenticated: boolean;
  user: AuthUser | null;
  error: string;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  retrySession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStatus>("checking");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [error, setError] = useState("");
  const sessionRequestId = useRef(0);

  const prepareUnauthenticatedSession = useCallback(
    async (requestId: number) => {
      api.setCsrfToken(null);
      queryClient.clear();
      setUser(null);
      try {
        const csrf = await api.getCsrfToken();
        if (requestId !== sessionRequestId.current) return;
        api.setCsrfToken(csrf.csrf_token);
        setStatus("unauthenticated");
      } catch (csrfError) {
        if (requestId !== sessionRequestId.current) return;
        setError(
          csrfError instanceof Error
            ? csrfError.message
            : "Could not prepare a secure login session",
        );
        setStatus("error");
      }
    },
    [queryClient],
  );

  const restoreSession = useCallback(async () => {
    const requestId = ++sessionRequestId.current;
    setStatus("checking");
    setError("");
    try {
      const session = await api.getSession();
      if (requestId !== sessionRequestId.current) return;
      api.setCsrfToken(session.csrf_token);
      setUser(session.user);
      setStatus("authenticated");
    } catch (sessionError) {
      if (requestId !== sessionRequestId.current) return;
      if (sessionError instanceof ApiError && sessionError.status === 401) {
        await prepareUnauthenticatedSession(requestId);
        return;
      }
      api.setCsrfToken(null);
      queryClient.clear();
      setUser(null);
      setError(
        sessionError instanceof Error
          ? sessionError.message
          : "Could not verify the current session",
      );
      setStatus("error");
    }
  }, [prepareUnauthenticatedSession, queryClient]);

  useEffect(() => {
    void restoreSession();
    function handleUnauthorized() {
      sessionRequestId.current += 1;
      api.setCsrfToken(null);
      queryClient.clear();
      setUser(null);
      setStatus("unauthenticated");
    }
    window.addEventListener(api.AUTH_UNAUTHORIZED_EVENT, handleUnauthorized);
    return () =>
      window.removeEventListener(api.AUTH_UNAUTHORIZED_EVENT, handleUnauthorized);
  }, [queryClient, restoreSession]);

  async function authenticate(
    action: (email: string, password: string) => Promise<api.AuthSession>,
    email: string,
    password: string,
  ) {
    const requestId = ++sessionRequestId.current;
    setStatus("checking");
    setError("");
    let loginSession: api.AuthSession;
    try {
      loginSession = await action(email, password);
    } catch (authenticationError) {
      if (requestId === sessionRequestId.current) {
        await prepareUnauthenticatedSession(requestId);
      }
      throw authenticationError;
    }

    api.setCsrfToken(loginSession.csrf_token);
    let verifiedSession: api.AuthSession;
    try {
      verifiedSession = await api.getSession();
    } catch (sessionError) {
      if (requestId === sessionRequestId.current) {
        await prepareUnauthenticatedSession(requestId);
      }
      if (sessionError instanceof ApiError && sessionError.status === 401) {
        throw new Error(
          "The login response was received, but the browser did not establish the authenticated session. Check the same-origin API proxy and VITE_API_URL configuration.",
          { cause: sessionError },
        );
      }
      throw sessionError;
    }
    if (requestId !== sessionRequestId.current) return;
    if (verifiedSession.user.id !== loginSession.user.id) {
      api.setCsrfToken(null);
      queryClient.clear();
      setUser(null);
      setStatus("unauthenticated");
      throw new Error("The authenticated session does not match the login account.");
    }

    queryClient.clear();
    api.setCsrfToken(verifiedSession.csrf_token);
    setUser(verifiedSession.user);
    setError("");
    setStatus("authenticated");
  }

  async function logout() {
    setError("");
    let loggedOut = false;
    try {
      await api.logout();
      loggedOut = true;
      api.setCsrfToken(null);
      queryClient.clear();
      setUser(null);
      setStatus("checking");
      const csrf = await api.getCsrfToken();
      api.setCsrfToken(csrf.csrf_token);
      setStatus("unauthenticated");
    } catch (logoutError) {
      setError(
        logoutError instanceof Error
          ? logoutError.message
          : "Could not prepare a secure login session",
      );
      if (loggedOut) setStatus("error");
    }
  }

  const value: AuthContextValue = {
    status,
    authenticated: status === "authenticated",
    user,
    error,
    login: (email, password) => authenticate(api.login, email, password),
    register: (email, password) => authenticate(api.register, email, password),
    logout,
    retrySession: restoreSession,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used within AuthProvider");
  return context;
}
