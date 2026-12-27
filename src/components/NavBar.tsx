"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Shield, Network, Fingerprint, ScrollText } from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Topology", icon: Network },
  { href: "/registry", label: "Registry & Scanner", icon: Fingerprint },
  { href: "/audit", label: "Audit & Policy", icon: ScrollText },
];

export function NavBar() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 border-b border-[#263445] bg-[#090E14]/95 backdrop-blur-sm">
      <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
        <Link
          href="/"
          className="flex items-center gap-2.5 text-[#F1F5F9] hover:text-white transition-colors control-nowrap"
        >
          <span className="flex h-8 w-8 items-center justify-center rounded-md border border-[#38BDF8]/40 bg-[#111923] text-[#38BDF8]">
            <Shield className="h-4 w-4" strokeWidth={2} />
          </span>
          <span className="font-display text-lg font-semibold tracking-tight">mcpgraph</span>
        </Link>

        <nav
          aria-label="Primary navigation"
          className="flex items-center gap-1 overflow-x-auto pb-0.5 sm:pb-0"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`control-nowrap inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  active
                    ? "bg-[#1A2431] text-[#F1F5F9] border border-[#33455C]"
                    : "text-[#93A5B8] border border-transparent hover:bg-[#111923] hover:text-[#F1F5F9]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" strokeWidth={1.9} />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
