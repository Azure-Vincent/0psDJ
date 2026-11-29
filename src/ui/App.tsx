import { useEffect, useState } from 'react';
import { ProgressProvider, go, useProgress, useRoute } from './state';
import { Dashboard } from './pages/Dashboard';
import { StartHere } from './pages/StartHere';
import { Curriculum } from './pages/Curriculum';
import { LessonPage } from './pages/LessonPage';
import { TroubleshootList, TroubleshootWorkspace } from './pages/Troubleshoot';
import { GuidedLabList, GuidedLabPage } from './pages/GuidedLab';
import { Reference } from './pages/Reference';
import { CaseStudyList, CaseStudyPage } from './pages/CaseStudies';
import { PacketLab } from './pages/PacketLab';
import { Glossary } from './pages/Glossary';
import { History } from './pages/History';
import { Settings } from './pages/Settings';
import { Search } from './pages/Search';
import { Builder } from './pages/Builder';
import { useUpdateStatus } from './updater';
import { LESSONS } from '../content/lessons';
import { CURRICULUM } from '../content/curriculum';

interface NavItem { path: string; label: string; prefix?: string }
interface NavGroup { id: string; title: string; items: NavItem[]; lessons?: boolean }

const TOP: NavItem[] = [
  { path: 'start', label: 'Start here' },
  { path: 'dashboard', label: 'Dashboard' },
  { path: 'curriculum', label: 'Curriculum' },
];

// Lessons grouped by curriculum module (collapsible), then practice and reference.
const GROUPS: NavGroup[] = [
  ...CURRICULUM.flatMap((m): NavGroup[] => {
    const ls = LESSONS.filter((l) => l.moduleId === m.id);
    return ls.length ? [{ id: `m-${m.id}`, title: m.title, lessons: true, items: ls.map((l) => ({ path: `lesson/${l.id}/what`, label: l.title.split(':')[0], prefix: `lesson/${l.id}/` })) }] : [];
  }),
  {
    id: 'practice', title: 'Practice', items: [
      { path: 'labs', label: 'Guided labs', prefix: 'labs' },
      { path: 'builder', label: 'Infrastructure Builder' },
      { path: 'troubleshoot', label: 'Troubleshooting lab', prefix: 'troubleshoot' },
      { path: 'cases', label: 'Case studies', prefix: 'cases' },
      { path: 'packets', label: 'Packet Lab' },
    ],
  },
  {
    id: 'reference', title: 'Reference', items: [
      { path: 'reference', label: 'Reference library' },
      { path: 'glossary', label: 'Glossary' },
      { path: 'history', label: 'History' },
      { path: 'settings', label: 'Settings' },
    ],
  },
];

const ALL_ITEMS = [...TOP, ...GROUPS.flatMap((g) => g.items)];

const SIDEBAR_KEY = 'infralab.sidebar';
const GROUPS_KEY = 'infralab.navGroups';
/** Below this width the sidebar becomes a drawer opened from the top bar. */
const NARROW = '(max-width: 900px)';

function readStored<T>(key: string, parse: (raw: string | null) => T): T {
  try {
    return parse(localStorage.getItem(key));
  } catch {
    return parse(null);
  }
}

function store(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage unavailable (private window): the choice lasts for this session only.
  }
}

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(() => typeof window !== 'undefined' && window.matchMedia(NARROW).matches);
  useEffect(() => {
    const mq = window.matchMedia(NARROW);
    const on = () => setNarrow(mq.matches);
    mq.addEventListener('change', on);
    return () => mq.removeEventListener('change', on);
  }, []);
  return narrow;
}

const isActive = (item: NavItem, path: string, head: string) => (item.prefix ? `${path}/`.startsWith(item.prefix.endsWith('/') ? item.prefix : `${item.prefix}/`) : path === item.path || head === item.path);

function Shell() {
  const route = useRoute();
  const { progress } = useProgress();
  const [q, setQ] = useState('');
  const [update] = useUpdateStatus();
  const narrow = useNarrow();
  // Wide screens: the sidebar can be hidden to give lessons, labs and terminals the full width (Ctrl+\ toggles it).
  const [collapsed, setCollapsed] = useState(() => readStored(SIDEBAR_KEY, (r) => r === 'collapsed'));
  // Narrow screens: the sidebar is a drawer, closed until the menu button is pressed.
  const [drawer, setDrawer] = useState(false);
  // Which navigation groups the reader has opened or closed (the group of the current page is always open).
  const [groups, setGroups] = useState<Record<string, boolean>>(() => readStored(GROUPS_KEY, (r) => { const v: unknown = r ? JSON.parse(r) : null; return (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as Record<string, boolean>; }));
  const path = route.join('/');
  const [head, a, b] = route;

  useEffect(() => store(SIDEBAR_KEY, collapsed ? 'collapsed' : 'open'), [collapsed]);
  useEffect(() => store(GROUPS_KEY, JSON.stringify(groups)), [groups]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === '\\') {
        e.preventDefault();
        if (window.matchMedia(NARROW).matches) setDrawer((d) => !d);
        else setCollapsed((c) => !c);
      } else if (e.key === 'Escape') setDrawer(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    const t = progress.settings.theme;
    if (t === 'system') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', t);
  }, [progress.settings.theme]);

  const current = ALL_ITEMS.find((i) => isActive(i, path, head));
  const pageTitle = head === 'search' ? 'Search' : current?.label ?? 'Dashboard';

  // A new page starts at the top, closes the drawer, and names itself in the window title.
  useEffect(() => {
    document.querySelector('.main')?.scrollTo({ top: 0 });
    setDrawer(false);
    document.title = `${pageTitle} · Cyber Owl Lab`;
  }, [path, pageTitle]);

  // The drawer takes focus when it opens, and the page behind it is inert until it closes.
  useEffect(() => {
    const open = narrow && drawer;
    document.getElementById('main')?.toggleAttribute('inert', open);
    if (open) document.querySelector<HTMLElement>('#sidebar .rail-toggle')?.focus();
  }, [narrow, drawer]);

  let page;
  switch (head) {
    case 'start': page = <StartHere />; break;
    case 'curriculum': page = <Curriculum />; break;
    case 'lesson': page = <LessonPage key={a} lessonId={a ?? 'ssh'} section={b ?? 'what'} />; break;
    case 'builder': page = <Builder />; break;
    case 'labs': page = a ? <GuidedLabPage key={a} id={a} /> : <GuidedLabList />; break;
    case 'troubleshoot': page = a ? <TroubleshootWorkspace key={a} id={a} /> : <TroubleshootList />; break;
    case 'commands': page = <Reference initialTab="command" />; break;
    case 'reference': page = <Reference />; break;
    case 'cases': page = a ? <CaseStudyPage key={a} id={a} /> : <CaseStudyList />; break;
    case 'packets': page = <PacketLab />; break;
    case 'glossary': page = <Glossary />; break;
    case 'history': page = <History id={a} />; break;
    case 'settings': page = <Settings />; break;
    case 'search': page = <Search key={window.location.hash} />; break;
    default: page = <Dashboard />;
  }

  const link = (i: NavItem) => {
    const active = (head === '' || head === undefined) && i.path === 'dashboard' ? true : isActive(i, path, head);
    return <a key={i.path} href={`#/${i.path}`} className={active ? 'active' : ''} aria-current={active ? 'page' : undefined}>{i.label}</a>;
  };
  const hidden = narrow ? !drawer : collapsed;
  const toggle = () => (narrow ? setDrawer((d) => !d) : setCollapsed((c) => !c));

  return (
    <div className={`app${!narrow && collapsed ? ' collapsed' : ''}${narrow ? ' narrow' : ''}`}>
      <button type="button" className="skip-link" onClick={() => document.getElementById('main')?.focus()}>Skip to content</button>
      {narrow && (
        <header className="topbar">
          <button type="button" className="rail-toggle" onClick={toggle} aria-label={drawer ? 'Close menu' : 'Open menu'} aria-expanded={drawer} aria-controls="sidebar">☰</button>
          <span className="topbar-brand"><span aria-hidden>🦉</span> Cyber Owl Lab</span>
          <span className="topbar-page">{pageTitle}</span>
        </header>
      )}
      {!narrow && collapsed && (
        <div className="rail">
          <button type="button" className="rail-toggle" onClick={toggle} aria-label="Show sidebar" aria-expanded={false} aria-controls="sidebar" title="Show sidebar (Ctrl+\)">☰</button>
        </div>
      )}
      {narrow && drawer && <div className="drawer-backdrop" onClick={() => setDrawer(false)} aria-hidden />}
      <aside id="sidebar" className="sidebar" hidden={hidden}>
        <div className="brand">
          <span aria-hidden>🦉</span> Cyber Owl Lab
          <button type="button" className="rail-toggle" style={{ marginLeft: 'auto' }} onClick={toggle} aria-label={narrow ? 'Close menu' : 'Hide sidebar'} aria-expanded title={narrow ? 'Close menu' : 'Hide sidebar (Ctrl+\\)'}>{narrow ? '✕' : '«'}</button>
        </div>
        <form className="search" role="search" onSubmit={(e) => { e.preventDefault(); if (q.trim()) go(`search?q=${encodeURIComponent(q.trim())}`); }}>
          <input type="search" placeholder="Search lessons, commands…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" />
        </form>
        <nav className="nav" aria-label="Main">
          {TOP.map(link)}
          {GROUPS.map((g) => {
            const hasActive = g.items.some((i) => isActive(i, path, head));
            // Lesson modules start closed (the list is long); practice and reference start open.
            const open = hasActive || (groups[g.id] ?? !g.lessons);
            return (
              <div key={g.id} className="nav-group">
                <button type="button" className="group" aria-expanded={open} aria-controls={`nav-${g.id}`} onClick={() => setGroups((s) => ({ ...s, [g.id]: !open }))} disabled={hasActive} title={hasActive ? 'Contains the current page' : undefined}>
                  <span className="group-caret" aria-hidden>{open ? '▾' : '▸'}</span>
                  <span className="group-title">{g.title}</span>
                  {g.lessons && <span className="group-count" aria-label={`${g.items.length} lessons`}>{g.items.length}</span>}
                </button>
                <div id={`nav-${g.id}`} className="group-items" hidden={!open}>{g.items.map(link)}</div>
              </div>
            );
          })}
        </nav>
        <div className="sidebar-foot">
          Offline · progress saved locally
          {update && ['available', 'ready', 'downloaded'].includes(update.state) && (
            <div><a href="#/settings">{update.state === 'ready' ? `Version ${update.latest} applies at the next start` : `Update ${update.latest ?? ''} available`}</a></div>
          )}
        </div>
      </aside>
      <main id="main" className="main" tabIndex={-1}>{page}</main>
    </div>
  );
}

export function App() {
  return (
    <ProgressProvider>
      <Shell />
    </ProgressProvider>
  );
}
