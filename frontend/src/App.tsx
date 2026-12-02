import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth';
import { Layout } from './components/Layout';
import { EmptyState, PageHeader, Spinner } from './components/ui';
import { usePageTitle } from './hooks';
import type { Role } from './types';
import Audit from './pages/Audit';
import Dashboard from './pages/Dashboard';
import Environments from './pages/Environments';
import Evaluation from './pages/Evaluation';
import Login from './pages/Login';
import NewChange from './pages/NewChange';
import Pipelines from './pages/Pipelines';
import RequestDetailPage from './pages/RequestDetail';
import Requests from './pages/Requests';
import RunDetailPage from './pages/RunDetail';
import Settings from './pages/Settings';
import Users from './pages/Users';

function RequireAuth() {
  const { user, loading, loggedOut } = useAuth();
  const loc = useLocation();
  if (loading) {
    return (
      <div className="fullpage">
        <Spinner label="Checking your session…" />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={loggedOut ? null : { from: `${loc.pathname}${loc.search}` }} />;
  return (
    <Layout>
      <Outlet />
    </Layout>
  );
}

function Forbidden({ role, roles, what }: { role: Role; roles: Role[]; what: string }) {
  usePageTitle('Not permitted');
  return (
    <>
      <PageHeader title="Not permitted" />
      <EmptyState title={`Your role (${role}) cannot view ${what}.`}>
        <p>This page is limited to: {roles.join(', ')}. The server enforces this on every request; no data is loaded for your account.</p>
      </EmptyState>
    </>
  );
}

function RequireRole({ roles, what, children }: { roles: Role[]; what: string; children: ReactNode }) {
  const { user } = useAuth();
  if (user && !roles.includes(user.role)) return <Forbidden role={user.role} roles={roles} what={what} />;
  return <>{children}</>;
}

function NotFound() {
  usePageTitle('Page not found');
  return (
    <>
      <PageHeader title="Page not found" />
      <EmptyState title="There is nothing at this address.">Use the navigation to return to a page that exists.</EmptyState>
    </>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<RequireAuth />}>
            <Route index element={<Dashboard />} />
            <Route path="new" element={<NewChange />} />
            <Route path="requests" element={<Requests />} />
            <Route path="requests/:id" element={<RequestDetailPage />} />
            <Route path="pipelines" element={<Pipelines />} />
            <Route path="pipelines/:id" element={<RunDetailPage />} />
            <Route path="environments" element={<Environments />} />
            <Route
              path="audit"
              element={
                <RequireRole roles={['approver', 'administrator']} what="the audit log">
                  <Audit />
                </RequireRole>
              }
            />
            <Route
              path="evaluation"
              element={
                <RequireRole roles={['approver', 'administrator']} what="the evaluation">
                  <Evaluation />
                </RequireRole>
              }
            />
            <Route path="settings" element={<Settings />} />
            <Route
              path="users"
              element={
                <RequireRole roles={['administrator']} what="user administration">
                  <Users />
                </RequireRole>
              }
            />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
