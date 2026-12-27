import {
  Inbox,
  KeyRound,
  LogOut,
  Moon,
  Newspaper,
  PanelRightClose,
  PanelRightOpen,
  Radio,
  ShieldCheck,
  Sun,
  UserRound,
  UsersRound,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from "react-router";

import { AuthCard, UserAvatar } from "@/components/page";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";

import { api } from "../api/auth";
import { useSession } from "../session/SessionContext";
import { TrafficPanel } from "./TrafficPanel";

const PANEL_HIDDEN = "requests-hidden";

interface PanelProps {
  panel: boolean;
  togglePanel: () => void;
}

export function Layout() {
  const { user } = useSession();
  const [panel, setPanel] = useState(() => localStorage.getItem(PANEL_HIDDEN) === null);

  function togglePanel() {
    if (panel) localStorage.setItem(PANEL_HIDDEN, "1");
    else localStorage.removeItem(PANEL_HIDDEN);
    setPanel(!panel);
  }

  return (
    <div className={cn("min-h-svh", panel && "xl:grid xl:grid-cols-[minmax(0,1fr)_24rem]")}>
      <div className={cn("min-w-0", user && "lg:grid lg:grid-cols-[16rem_minmax(0,1fr)]")}>
        {user ? <Sidebar {...{ panel, togglePanel }} /> : <GuestBar {...{ panel, togglePanel }} />}
        <main className="min-w-0 px-4 py-8 sm:px-8 lg:py-10">
          <div className={cn("mx-auto", user ? "max-w-3xl" : "max-w-4xl")}>
            <Outlet />
          </div>
        </main>
      </div>
      {panel && <TrafficPanel className="sticky top-0 hidden h-svh border-l xl:flex" />}
    </div>
  );
}

function Brand() {
  return (
    <Link to="/" className="flex items-center gap-2.5 font-heading text-lg font-bold">
      <img src="/favicon.svg" alt="" className="size-7" />
      FullAuth
    </Link>
  );
}

const itemStyle =
  "flex items-center gap-2.5 rounded-md px-2.5 py-2 sm:px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors outline-none hover:bg-accent hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50";

function NavItem({ to, icon: Icon, label }: { to: string; icon: LucideIcon; label: string }) {
  return (
    <NavLink
      to={to}
      className={({ isActive }) => cn(itemStyle, isActive && "bg-accent text-foreground")}
    >
      <Icon className="hidden size-4.5 sm:block" aria-hidden />
      {label}
    </NavLink>
  );
}

/** The demo's own inbox page, or Mailpit when a mail server catches the mail. */
function InboxItem() {
  const { demo } = useSession();
  if (!demo) return null;
  if (!demo.mail_ui_url) return <NavItem to="/inbox" icon={Inbox} label="Inbox" />;
  return (
    <a href={demo.mail_ui_url} target="_blank" rel="noreferrer" className={itemStyle}>
      <Inbox className="hidden size-4.5 sm:block" aria-hidden />
      Inbox
    </a>
  );
}

function Tools({ panel, togglePanel }: PanelProps) {
  const { resolvedTheme, setTheme } = useTheme();
  const dark = resolvedTheme === "dark";
  return (
    <div className="flex items-center gap-1">
      <Button
        variant="ghost"
        size="icon-lg"
        aria-label={dark ? "Use light theme" : "Use dark theme"}
        onClick={() => setTheme(dark ? "light" : "dark")}
      >
        {dark ? <Sun /> : <Moon />}
      </Button>
      <Button
        variant="ghost"
        size="icon-lg"
        className="hidden xl:inline-flex"
        aria-label={panel ? "Hide API requests" : "Show API requests"}
        title={panel ? "Hide API requests" : "Show API requests"}
        onClick={togglePanel}
      >
        {panel ? <PanelRightClose /> : <PanelRightOpen />}
      </Button>
      <Sheet>
        <SheetTrigger asChild>
          <Button variant="outline" size="lg" className="xl:hidden">
            <Radio />
            Requests
          </Button>
        </SheetTrigger>
        <SheetContent className="w-full gap-0 p-0 sm:max-w-md">
          <SheetTitle className="sr-only">API requests</SheetTitle>
          <SheetDescription className="sr-only">
            What this page sends to the API and gets back
          </SheetDescription>
          <TrafficPanel className="h-full [&>header]:pr-14" />
        </SheetContent>
      </Sheet>
    </div>
  );
}

function GuestBar(props: PanelProps) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-2 px-4 py-4 sm:px-8">
      <Brand />
      <div className="flex items-center gap-1">
        <nav aria-label="Main">
          <InboxItem />
        </nav>
        <Tools {...props} />
      </div>
    </header>
  );
}

function Sidebar(props: PanelProps) {
  const { user, endSession } = useSession();
  const navigate = useNavigate();
  if (!user) return null;

  async function leave() {
    try {
      await api.logout();
    } catch {
      toast.error("Could not sign you out. Check your connection and try again.");
      return;
    }
    endSession();
    await navigate("/login");
  }

  return (
    <div className="flex flex-col gap-3 border-b bg-card p-4 lg:sticky lg:top-0 lg:h-svh lg:gap-6 lg:border-r lg:border-b-0">
      <div className="flex items-center justify-between gap-2 lg:flex-wrap">
        <Brand />
        <Tools {...props} />
      </div>
      <nav aria-label="Main" className="flex min-h-0 flex-1 flex-wrap gap-1 p-0.5 lg:flex-col lg:flex-nowrap lg:overflow-y-auto">
        <NavItem to="/profile" icon={UserRound} label="Profile" />
        <NavItem to="/security" icon={ShieldCheck} label="Security" />
        <NavItem to="/articles" icon={Newspaper} label="Articles" />
        <NavItem to="/access" icon={KeyRound} label="Access" />
        {user.is_superuser && <NavItem to="/admin" icon={UsersRound} label="Admin" />}
        <InboxItem />
        <div className="hidden items-center gap-2.5 border-t pt-4 lg:mt-auto lg:flex">
          <UserAvatar name={user.display_name || user.email} />
          <div className="min-w-0 text-sm">
            {user.display_name && <p className="truncate font-medium">{user.display_name}</p>}
            <p className="truncate text-muted-foreground">{user.email}</p>
          </div>
        </div>
        <button type="button" className={itemStyle} onClick={leave}>
          <LogOut className="hidden size-4.5 sm:block" aria-hidden />
          Sign out
        </button>
      </nav>
    </div>
  );
}

export function RequireUser() {
  const { user, farewell } = useSession();
  const { pathname } = useLocation();
  if (user) return <Outlet />;
  return <Navigate to="/login" replace state={farewell ? null : { from: pathname }} />;
}

export function RequireSuperuser() {
  const { user } = useSession();
  if (user?.is_superuser) return <Outlet />;
  return (
    <AuthCard
      title="You can't open this page"
      description="It is for administrators. Ask one of them if you need access."
    >
      <Button asChild className="h-10 w-full">
        <Link to="/">Go to your profile</Link>
      </Button>
    </AuthCard>
  );
}

export function RequireGuest() {
  const { user } = useSession();
  const from = (useLocation().state as { from?: string } | null)?.from;
  return user ? <Navigate to={from ?? "/profile"} replace /> : <Outlet />;
}
