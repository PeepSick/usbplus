import Link from "next/link";
import { Github, Mail } from "lucide-react";
import { DEFAULT_PACK } from "@/lib/default-skillpack";

/* eslint-disable @next/next/no-img-element */
// A plain <img> on purpose: the footer brand mark is one fixed-size
// decorative PNG, and next/image would add an optimizer pipeline + size
// contract for it. This disables the repo's only lint warning here.
export function Footer() {
  return (
    <footer className="mt-auto border-t border-white/10 bg-slate-950/70 backdrop-blur-md">
      <div className="mx-auto max-w-7xl px-6 py-14">
        <div className="grid gap-10 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <div className="flex items-baseline gap-2">
              <span className="bg-gradient-to-r from-cyan-300 to-violet-400 bg-clip-text text-lg font-black tracking-tight text-transparent">
                usb
              </span>
              <span className="text-[10px] uppercase tracking-[0.24em] text-slate-500">
                Universal Systems Bridge
              </span>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              One portable capability format for AI agents — 529 secscan-verified skills,
              sha256-signed installers, 16 runtime targets.
            </p>
            <div className="mt-3 flex items-center gap-2 text-xs text-slate-500">
              <img
                src="/peepsicklabs-logo.png"
                alt="PeepSick Labs"
                className="h-5 w-auto rounded opacity-80"
              />
              <span>
                · A PeepSick Labs product — operated by Peepsick Limited (UK).
              </span>
            </div>
          </div>

          <div>
            <h4 className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-300">
              Contact
            </h4>
            <ul className="mt-4 space-y-3 text-sm text-slate-300">
              <li className="flex items-center gap-2">
                <Mail className="h-4 w-4 flex-shrink-0 text-slate-500" />
                <a
                  href="mailto:info@peepsicklabs.com"
                  className="hover:text-cyan-300"
                >
                  info@peepsicklabs.com
                </a>
              </li>
              <li>
                <a
                  href="https://www.peepsicklabs.com"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-cyan-300"
                >
                  peepsicklabs.com
                </a>
              </li>
              <li>
                <a
                  href="https://peepsick.com"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-cyan-300"
                >
                  peepsick.com
                </a>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-300">
              Platform
            </h4>
            <ul className="mt-4 space-y-3 text-sm text-slate-300">
              <li>
                <Link
                  href="/api/skills?target=generic"
                  className="hover:text-cyan-300"
                >
                  Manifest JSON
                </Link>
              </li>
              <li>
                <Link href="/api/version" className="hover:text-cyan-300">
                  Version API
                </Link>
              </li>
              <li>
                <Link href="/mesh" className="hover:text-cyan-300">
                  Agent Mesh Command Center
                </Link>
              </li>
              <li>
                <a
                  href="https://github.com/PeepSick/usbplus"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 hover:text-cyan-300"
                >
                  <Github className="h-4 w-4" />
                  GitHub
                </a>
              </li>
              <li>
                <a
                  href="https://www.npmjs.com/package/@peepsick/usb-cli"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-cyan-300"
                >
                  npm — @peepsick/usb-cli
                </a>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-300">
              Legal
            </h4>
            <ul className="mt-4 space-y-3 text-sm text-slate-300">
              <li>License: MIT</li>
              <li>© 2026 PeepSick Labs · Peepsick Limited (UK)</li>
              <li>Catalog v{DEFAULT_PACK.version} · 529 skills</li>
              <li className="text-xs text-slate-500">
                All skill content original. Inspired by{" "}
                <a
                  href="https://mcpservers.org/agent-skills"
                  target="_blank"
                  rel="noreferrer"
                  className="underline decoration-dotted hover:text-cyan-300"
                >
                  mcpservers.org
                </a>{" "}
                ecosystem.
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-10 rounded-xl border border-white/5 bg-white/[0.02] px-4 py-3 text-center text-xs text-slate-500">
          Agent Mesh: Phase 7 closed · federation is experimental and off by default · Phase 8 not started
        </div>

        <div className="mt-6 flex flex-col items-center gap-2 border-t border-white/5 pt-6 text-center text-xs text-slate-500 sm:flex-row sm:justify-between">
          <span>
            Built in public · Universal Systems Bridge is a PeepSick Labs
            product — operated by Peepsick Limited (UK).
          </span>
          <span className="font-mono">
            16 provider targets · 1 portable pack
          </span>
        </div>
      </div>
    </footer>
  );
}
