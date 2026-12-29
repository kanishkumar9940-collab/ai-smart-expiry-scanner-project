import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { expect, test, vi } from "vitest";

import * as api from "./api";
import { AuthProvider, useAuth } from "./auth";

vi.mock("./api", () => ({
  ApiError: class ApiError extends Error {
    constructor(message: string, readonly status: number) {
      super(message);
    }
  },
  AUTH_UNAUTHORIZED_EVENT: "expiry-scanner:unauthorized",
  getCsrfToken: vi.fn().mockResolvedValue({ csrf_token: "bootstrap-csrf" }),
  getSession: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  register: vi.fn(),
  setCsrfToken: vi.fn(),
}));

function AuthStatus() {
  const auth = useAuth();
  return (
    <>
      <p>{auth.status}</p>
      <p>{auth.user?.email || "No session user"}</p>
    </>
  );
}

function LoginAction() {
  const auth = useAuth();
  const [message, setMessage] = useState("");

  return (
    <>
      <button
        onClick={() =>
          void auth.login("person@example.com", "password123").catch((error: Error) =>
            setMessage(error.message),
          )
        }
      >
        Log in
      </button>
      <p>{message}</p>
    </>
  );
}

function LogoutAction() {
  const auth = useAuth();
  return <button onClick={() => void auth.logout()}>Log out</button>;
}

test("waits for session verification and clears state on an expired-session response", async () => {
  let resolveSession!: (session: api.AuthSession) => void;
  vi.mocked(api.getSession).mockReturnValue(
    new Promise((resolve) => {
      resolveSession = resolve;
    }),
  );
  const queryClient = new QueryClient();
  queryClient.setQueryData(["private"], { value: "private account data" });

  render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AuthStatus />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(screen.getByText("checking")).toBeInTheDocument();
  expect(screen.getByText("No session user")).toBeInTheDocument();

  resolveSession({
    user: { id: "user-1", email: "person@example.com" },
    csrf_token: "csrf-value",
  });
  expect(await screen.findByText("authenticated")).toBeInTheDocument();
  expect(screen.getByText("person@example.com")).toBeInTheDocument();

  window.dispatchEvent(new Event(api.AUTH_UNAUTHORIZED_EVENT));

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  expect(screen.getByText("No session user")).toBeInTheDocument();
  expect(queryClient.getQueryData(["private"])).toBeUndefined();
  expect(api.setCsrfToken).toHaveBeenLastCalledWith(null);
});

test("verifies the cookie-backed session before marking login authenticated", async () => {
  vi.mocked(api.getCsrfToken).mockClear();
  vi.mocked(api.getSession).mockReset();
  vi.mocked(api.login).mockReset();
  const loginResponse = {
    user: { id: "user-2", email: "person@example.com" },
    csrf_token: "login-csrf",
  };
  vi.mocked(api.getSession)
    .mockRejectedValueOnce(new api.ApiError("Authentication required", 401))
    .mockResolvedValueOnce({
      user: loginResponse.user,
      csrf_token: "verified-csrf",
    });
  vi.mocked(api.login).mockResolvedValueOnce(loginResponse);

  render(
    <QueryClientProvider client={new QueryClient()}>
      <AuthProvider>
        <AuthStatus />
        <LoginAction />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Log in" }));

  expect(await screen.findByText("authenticated")).toBeInTheDocument();
  expect(screen.getByText("person@example.com")).toBeInTheDocument();
  expect(api.getSession).toHaveBeenCalledTimes(2);
  expect(api.getCsrfToken).toHaveBeenCalledTimes(1);
  expect(api.setCsrfToken).toHaveBeenLastCalledWith("verified-csrf");
});

test("does not accept a login response when the browser session cookie is absent", async () => {
  vi.mocked(api.getCsrfToken).mockReset().mockResolvedValue({
    csrf_token: "bootstrap-csrf",
  });
  vi.mocked(api.getSession).mockReset();
  vi.mocked(api.login).mockReset();
  vi.mocked(api.getSession)
    .mockRejectedValueOnce(new api.ApiError("Authentication required", 401))
    .mockRejectedValueOnce(new api.ApiError("Authentication required", 401));
  vi.mocked(api.login).mockResolvedValueOnce({
    user: { id: "user-3", email: "person@example.com" },
    csrf_token: "csrf-value",
  });

  render(
    <QueryClientProvider client={new QueryClient()}>
      <AuthProvider>
        <AuthStatus />
        <LoginAction />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Log in" }));

  expect(
    await screen.findByText(
      /browser did not establish the authenticated session/i,
    ),
  ).toBeInTheDocument();
  expect(screen.getByText("unauthenticated")).toBeInTheDocument();
  expect(api.getCsrfToken).toHaveBeenCalledTimes(2);
  expect(api.setCsrfToken).toHaveBeenLastCalledWith("bootstrap-csrf");
});

test("a missing session is treated as unauthenticated after verification", async () => {
  vi.mocked(api.getCsrfToken).mockClear();
  vi.mocked(api.getSession).mockReset();
  vi.mocked(api.getSession).mockRejectedValueOnce(new api.ApiError("Unauthorized", 401));
  const queryClient = new QueryClient();

  render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <AuthStatus />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  expect(api.getCsrfToken).toHaveBeenCalledTimes(1);
  expect(api.setCsrfToken).toHaveBeenLastCalledWith("bootstrap-csrf");
});

test("refreshes the pre-auth CSRF token after rejected credentials", async () => {
  vi.mocked(api.getCsrfToken).mockReset().mockResolvedValue({
    csrf_token: "bootstrap-csrf",
  });
  vi.mocked(api.getSession).mockReset();
  vi.mocked(api.getSession).mockRejectedValueOnce(
    new api.ApiError("Unauthorized", 401),
  );
  vi.mocked(api.login).mockReset();
  vi.mocked(api.login).mockRejectedValueOnce(
    new api.ApiError("Invalid credentials", 401),
  );

  render(
    <QueryClientProvider client={new QueryClient()}>
      <AuthProvider>
        <AuthStatus />
        <LoginAction />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Log in" }));

  expect(await screen.findByText("Invalid credentials")).toBeInTheDocument();
  expect(screen.getByText("unauthenticated")).toBeInTheDocument();
  expect(api.getCsrfToken).toHaveBeenCalledTimes(2);
  expect(api.setCsrfToken).toHaveBeenLastCalledWith("bootstrap-csrf");
});

test("refreshes the pre-auth CSRF token after logout clears cookies", async () => {
  vi.mocked(api.getCsrfToken).mockReset().mockResolvedValue({
    csrf_token: "bootstrap-csrf",
  });
  vi.mocked(api.getSession).mockReset();
  vi.mocked(api.getSession).mockResolvedValueOnce({
    user: { id: "user-4", email: "person@example.com" },
    csrf_token: "authenticated-csrf",
  });
  vi.mocked(api.logout).mockReset();
  vi.mocked(api.logout).mockResolvedValueOnce({ logged_out: true });

  render(
    <QueryClientProvider client={new QueryClient()}>
      <AuthProvider>
        <AuthStatus />
        <LogoutAction />
      </AuthProvider>
    </QueryClientProvider>,
  );

  expect(await screen.findByText("authenticated")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Log out" }));

  expect(await screen.findByText("unauthenticated")).toBeInTheDocument();
  expect(api.getCsrfToken).toHaveBeenCalledTimes(1);
  expect(api.setCsrfToken).toHaveBeenLastCalledWith("bootstrap-csrf");
});
