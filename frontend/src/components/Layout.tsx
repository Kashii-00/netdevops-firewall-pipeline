import { useEffect, useRef, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useAuth } from '../auth';

const NAV: Array<{ to: string; label: string; end?: boolean }> = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/new', label: 'New Change' },
  { to: '/requests', label: 'Requests' },
  { to: '/pipelines', label: 'Pipelines' },
  { to: '/environments', label: 'Firewall Environments' },
  { to: '/audit', label: 'Audit Log' },
  { to: '/evaluation', label: 'Evaluation' },
  { to: '/settings', label: 'Settings' },
];

function UserMenu() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (root.current && !root.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        trigger.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  if (!user) return null;
  return (
    <div className="usermenu" ref={root}>
      <button ref={trigger} type="button" className="usermenu__btn" aria-expanded={open} aria-controls="user-menu-panel" onClick={() => setOpen((o) => !o)}>
        <span className="usermenu__name">{user.username}</span>
        <span className="usermenu__role">{user.role}</span>
        <span aria-hidden="true">▾</span>
        <span className="sr-only">User menu</span>
      </button>
      {open && (
        <div id="user-menu-panel" className="usermenu__panel">
          <p className="usermenu__who">
            Signed in as <strong>{user.username}</strong>
            <br />
            Role: {user.role}
          </p>
          <button
            type="button"
            className="btn btn--secondary btn--block"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void logout().finally(() => setBusy(false));
            }}
          >
            {busy ? 'Logging out…' : 'Log out'}
          </button>
        </div>
      )}
    </div>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);
  const [navOpen, setNavOpen] = useState(false);

  // Move focus to the content on route changes so keyboard and screen-reader users land on the new page.
  useEffect(() => {
    setNavOpen(false);
    if (first.current) {
      first.current = false;
      return;
    }
    main.current?.focus();
  }, [pathname]);

  const items = user?.role === 'administrator' ? [...NAV, { to: '/users', label: 'Users' }] : NAV;
  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <aside className="sidebar">
        <div className="sidebar__brand">
          <span className="brand__mark" aria-hidden="true">
            ⛨
          </span>
          <span className="brand__text">
            NetDevOps
            <small>Firewall change pipeline</small>
          </span>
          <button type="button" className="nav-toggle" aria-expanded={navOpen} aria-controls="primary-nav" onClick={() => setNavOpen((o) => !o)}>
            Menu
          </button>
        </div>
        <nav id="primary-nav" aria-label="Primary" className={`nav${navOpen ? ' nav--open' : ''}`}>
          <ul>
            {items.map((i) => (
              <li key={i.to}>
                <NavLink to={i.to} end={i.end} className={({ isActive }) => `nav__link${isActive ? ' nav__link--active' : ''}`}>
                  {i.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
      </aside>
      <div className="content">
        <header className="topbar">
          <p className="topbar__note">All times are shown in UTC</p>
          <UserMenu />
        </header>
        <main id="main" ref={main} tabIndex={-1} className="main">
          {children}
        </main>
      </div>
    </div>
  );
}
