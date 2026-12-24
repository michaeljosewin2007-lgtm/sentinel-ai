import { lazy, Suspense } from "react";
import { Link, Route, Routes } from "react-router";
import { SessionProvider } from "./session";
import { Shell } from "./shell";
import { Empty, ToastProvider } from "./ui";

const page = (load: () => Promise<{ default: React.ComponentType }>) => {
  const Content = lazy(load);
  return (
    <Suspense fallback={null}>
      <Content />
    </Suspense>
  );
};

const PAGES: [string, React.ReactNode][] = [
  ["/", page(() => import("./pages/Overview"))],
  ["/events", page(() => import("./pages/Events"))],
  ["/inspect", page(() => import("./pages/Inspect"))],
  ["/trust", page(() => import("./pages/Trust"))],
  ["/tools", page(() => import("./pages/Tools"))],
  ["/leakage", page(() => import("./pages/Leakage"))],
  ["/documents", page(() => import("./pages/Documents"))],
  ["/lab", page(() => import("./pages/Lab"))],
  ["/policies", page(() => import("./pages/Policies"))],
  ["/reports", page(() => import("./pages/Reports"))],
  ["/settings", page(() => import("./pages/Settings"))],
];

export const App = () => (
  <ToastProvider>
    <SessionProvider>
      <Routes>
        <Route element={<Shell />}>
          {PAGES.map(([path, element]) => (
            <Route key={path} path={path} element={element} />
          ))}
          <Route
            path="*"
            element={
              <Empty title="This page does not exist">
                <Link to="/" className="text-accent underline underline-offset-2">
                  Go to the overview
                </Link>
              </Empty>
            }
          />
        </Route>
      </Routes>
    </SessionProvider>
  </ToastProvider>
);
