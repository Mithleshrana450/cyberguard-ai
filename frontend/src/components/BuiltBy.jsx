import React from 'react';
import { ExternalLink } from 'lucide-react';

const PORTFOLIO = 'https://mithleshrana450.github.io/mithleshrana-portfolio/';

/** Who made the site, with a link to the portfolio. `button` adds a clear "Connect with me" button. */
export default function BuiltBy({ button = false }) {
    const link = { href: PORTFOLIO, target: '_blank', rel: 'noopener' };
    return (
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <p>Built by <a {...link} className="font-medium text-cyan-400 hover:text-cyan-300 underline underline-offset-2">Mithlesh Rana</a></p>
            {button && (
                <a {...link} className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-surface border border-border text-slate-200 hover:border-slate-600">
                    Connect with me<ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                </a>
            )}
        </div>
    );
}
