import React from 'react';
import {
    Activity, AlertTriangle, BarChart3, Bot, Bug, Building2, FileText, Fingerprint, Globe, Laptop,
    LayoutDashboard, MailWarning, Network, Radar, Server, Settings, Users,
} from 'lucide-react';

/** One icon per page, for the menu and the page title. */
export const PAGE_ICONS = {
    overview: LayoutDashboard,
    assets: Server,
    scanner: Radar,
    vulnerabilities: Bug,
    siem: Activity,
    endpoints: Laptop,
    'threat-intel': Globe,
    forensics: Fingerprint,
    phishing: MailWarning,
    network: Network,
    'ai-assistant': Bot,
    incidents: AlertTriangle,
    reports: FileText,
    analytics: BarChart3,
    team: Building2,
    admin: Users,
    settings: Settings,
};

const SIDES = ['front', 'right', 'back', 'left', 'top', 'bottom'];

/** Title of a page with its icon on a cube, which turns once when the page opens and again when pointed at. */
export default function PageHead({ page, children }) {
    const Icon = PAGE_ICONS[page];
    return (
        <div className="cg-head">
            <div className="cg-cube" aria-hidden="true">
                <div>{SIDES.map((side) => <span key={side} className={`cg-cube-${side}`}><Icon /></span>)}</div>
            </div>
            <div className="min-w-0">{children}</div>
        </div>
    );
}
