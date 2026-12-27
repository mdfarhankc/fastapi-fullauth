import "./styles.css";

import { ThemeProvider } from "next-themes";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Navigate, createBrowserRouter } from "react-router";
import { RouterProvider } from "react-router/dom";

import { Toaster } from "@/components/ui/sonner";

import { AccessPage } from "./pages/AccessPage";
import { AdminPage } from "./pages/AdminPage";
import { ArticlesPage } from "./pages/ArticlesPage";
import { ForgotPasswordPage, ResetPasswordPage, VerifyEmailPage } from "./pages/EmailPages";
import { InboxPage } from "./pages/InboxPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { LoginPage } from "./pages/LoginPage";
import { DemoProviderPage, OAuthCallbackPage } from "./pages/OAuthPages";
import { ProfilePage } from "./pages/ProfilePage";
import { RegisterPage } from "./pages/RegisterPage";
import { SecurityPage } from "./pages/security/SecurityPage";
import { SessionProvider } from "./session/SessionContext";
import { Layout, RequireGuest, RequireSuperuser, RequireUser } from "./shell/Layout";

const router = createBrowserRouter([
  {
    element: <Layout />,
    children: [
      { path: "/", element: <Navigate to="/profile" replace /> },
      {
        element: <RequireGuest />,
        children: [
          { path: "/login", element: <LoginPage /> },
          { path: "/register", element: <RegisterPage /> },
          { path: "/forgot-password", element: <ForgotPasswordPage /> },
        ],
      },
      {
        element: <RequireUser />,
        children: [
          { path: "/profile", element: <ProfilePage /> },
          { path: "/security", element: <SecurityPage /> },
          { path: "/articles", element: <ArticlesPage /> },
          { path: "/access", element: <AccessPage /> },
          {
            element: <RequireSuperuser />,
            children: [{ path: "/admin", element: <AdminPage /> }],
          },
        ],
      },
      { path: "/reset-password", element: <ResetPasswordPage /> },
      { path: "/verify-email", element: <VerifyEmailPage /> },
      { path: "/oauth/callback/:provider", element: <OAuthCallbackPage /> },
      { path: "/demo-provider", element: <DemoProviderPage /> },
      { path: "/inbox", element: <InboxPage /> },
      { path: "*", element: <NotFoundPage /> },
    ],
  },
]);

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root");
createRoot(root).render(
  <StrictMode>
    <ThemeProvider attribute="class" disableTransitionOnChange>
      <SessionProvider>
        <RouterProvider router={router} />
      </SessionProvider>
      <Toaster position="top-center" className="toaster group font-sans!" />
    </ThemeProvider>
  </StrictMode>,
);
