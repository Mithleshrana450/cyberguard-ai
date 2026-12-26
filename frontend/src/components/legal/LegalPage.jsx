import React, { useEffect } from 'react';
import BuiltBy from '../BuiltBy';

// Who runs this site. The VITE_LEGAL_* variables (Vercel → Settings → Environment Variables) replace these.
// They are public: everyone who opens the pages can read them.
const OPERATOR = (import.meta.env.VITE_LEGAL_OPERATOR || 'Mithlesh Rana').trim();
const EMAIL = (import.meta.env.VITE_LEGAL_EMAIL || 'techmr236@gmail.com').trim();
const COUNTRY = (import.meta.env.VITE_LEGAL_COUNTRY || 'India').trim();
const UPDATED = '25 December 2026';

const Contact = () => EMAIL
    ? <a href={`mailto:${EMAIL}`} className="text-cyan-400 hover:text-cyan-300 underline">{EMAIL}</a>
    : <strong className="text-amber-300">the operator (no contact address has been published yet)</strong>;

const Section = ({ title, children }) => (
    <section className="space-y-2">
        <h2 className="text-base font-semibold text-white">{title}</h2>
        {children}
    </section>
);
const List = ({ items }) => <ul className="list-disc pl-5 space-y-1">{items.map((item, i) => <li key={i}>{item}</li>)}</ul>;
const Table = ({ head, rows }) => (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={head.join(', ')}>
        <table className="w-full text-left text-xs border border-[#1E293B]">
            <thead><tr>{head.map((h) => <th key={h} scope="col" className="p-2 border-b border-[#1E293B] text-white">{h}</th>)}</tr></thead>
            <tbody>{rows.map((r) => <tr key={r[0]}>{r.map((c, i) => <td key={i} className="p-2 border-b border-[#1E293B] align-top">{c}</td>)}</tr>)}</tbody>
        </table>
    </div>
);

const Privacy = () => (
    <>
        <Section title="1. Who is responsible">
            <p>CyberGuard AI is run by {OPERATOR || 'its operator'} (“we”). For questions about your data, contact <Contact />.</p>
            <p>When an organization uses CyberGuard AI, it decides which security data it sends us and who can see it. We store and process that data for the organization. If your employer or client uses CyberGuard AI, please ask them first.</p>
        </Section>
        <Section title="2. What we store">
            <Table head={['Data', 'Details']} rows={[
                ['Your account', 'Name, email address, password (only as a one-way hash), role, and the organizations and teams you belong to. If you turn on two-factor sign-in: the key for your authenticator app (encrypted) and your backup codes (only as one-way hashes).'],
                ['Sign-ins', 'Time, email address, IP address and whether the sign-in worked. Used to notice attacks on accounts.'],
                ['Activity log', 'Security-relevant actions such as invitations, role changes and approvals, with who did them and when.'],
                ['Security data your organization adds', 'Assets, scans, vulnerabilities, incidents, cases, notes and indicators. Log events and network records can contain usernames, IP addresses and device names of other people.'],
                ['Device agent (only if installed)', 'Device name, IP addresses, operating system, installed software, CPU, memory and disk use, and sign-in and account events. The agent does not collect files, browsing history, keystrokes or screenshots.'],
                ['Files and emails you check', 'The file or email itself is not kept. We keep the results, such as file name, size, fingerprints and photo details (these can include a location), and for phishing checks a short extract of the text.'],
                ['AI assistant', 'Your questions, the answers and which records they are based on. You can clear this history in the assistant. The activity log notes that a question was asked, not what it was. We also count AI requests per day.'],
                ['Notifications', 'Your notifications and which emails you want. If your organization connects Slack, Microsoft Teams or another tool: the link to it (encrypted) and the messages sent there.'],
            ]} />
        </Section>
        <Section title="3. Why we use it">
            <List items={[
                'To run the service your organization asked for, including alerts, reports and emails.',
                'To keep accounts and the service secure, and to investigate misuse.',
                'To fix problems and to meet legal duties.',
            ]} />
            <p>We do not sell personal data, show advertising or use advertising trackers.</p>
        </Section>
        <Section title="4. Companies that process data for the service">
            <Table head={['Company', 'What it receives']} rows={[
                ['Vercel', 'Delivers this website and passes requests on. It sees your IP address and the requests.'],
                ['Render', 'Runs the application and short-lived data such as request counters.'],
                ['Neon', 'Stores the database.'],
                ['Brevo', 'Sends emails: your email address, your name and the message.'],
                ['Slack, Microsoft Teams or another tool', 'Only if an owner or admin of your organization connects it: what kind of alert happened, how serious it is, the organization’s name or number, and a link. No names of people, addresses or incident titles.'],
                ['Cloudflare', 'Runs the “are you human” check when you sign in or sign up, using your IP address and browser details.'],
                ['Google Fonts', 'Delivers the fonts of this website. It sees your IP address.'],
                ['Groq (AI)', 'Your questions to the assistant, recent messages in that conversation, and the security records needed for the answer: titles, descriptions, severity, dates, names of assets and addresses of scanned websites. For phishing checks: the findings, which can quote the message you checked. Before sending, we replace IP addresses and email addresses, and for the assistant also user names and device names that we know. This is automatic and can miss something, for example a name inside free text. An owner can turn AI off for the organization; then nothing is sent.'],
                ['VirusTotal, AbuseIPDB, AlienVault OTX, URLhaus', 'The address, domain, link or file fingerprint you look up in Threat Intelligence, if the service is switched on. Do not look up confidential values: these services may share them.'],
            ]} />
            <p>These companies may process data in other countries. Do not enter passwords, health data or other confidential details into the AI assistant.</p>
        </Section>
        <Section title="5. How long we keep it">
            <List items={[
                'Log events and network records: 7, 30 or 90 days, depending on the organization’s plan.',
                'Notifications: 30 days after you read them, at most 90 days unread. Messages to Slack, Teams or other tools: 30 days here; what those services keep is up to them.',
                'Background job records: 30 days after they finish.',
                'Everything else, including accounts, sign-in records and the activity log: until you delete your account, someone deletes the entry, or it is no longer needed. There is no fixed automatic limit for these yet.',
            ]} />
            <p>Deleted data can remain in database backups for a limited time.</p>
        </Section>
        <Section title="6. Cookies and browser storage">
            <p>We set one cookie, which keeps you signed in for up to 7 days. Your browser also stores your theme, your selected organization and a security token. All of this is needed for the site to work. Cloudflare may set its own cookie for its check.</p>
        </Section>
        <Section title="7. Security">
            <p>We use encrypted connections, hashed passwords, optional two-factor sign-in, access checks for every organization and activity logs. No online service is completely secure. If a breach affects your personal data, we will tell you and the authorities where the law requires it.</p>
        </Section>
        <Section title="8. Your rights">
            <p>Depending on where you live, you can ask for a copy of your data, a correction, deletion or a limit on its use, and you can complain to your data protection authority. You can delete your account yourself under Settings. Your name, email address, sign-in records, AI chats and notifications are then deleted, and so is every organization in which you are the only member. In organizations with other members, your work stays and shows “Deleted user”; custody logs of forensic cases keep your name and email address as proof of who handled the evidence, and free text that people typed is not changed. Copies can remain in database backups for a limited time. For everything else, contact <Contact /> from the email address of your account. We may keep records that the law or an ongoing security investigation requires.</p>
        </Section>
        <Section title="9. Children and changes">
            <p>The service is meant for organizations and is not for people under 18. If we change this policy in an important way, we will update the date above and tell account holders in the app or by email.</p>
        </Section>
    </>
);

const Terms = () => (
    <>
        <Section title="1. The agreement">
            <p>These terms apply between you and {OPERATOR || 'the operator of CyberGuard AI'} (“we”) when you use CyberGuard AI. By creating an account you accept them. If you act for an organization, you confirm that you are allowed to accept them for it. You must be at least 18.</p>
        </Section>
        <Section title="2. Your account">
            <List items={[
                'Give correct details and keep your password secret.',
                'Tell us quickly if you think someone else used your account.',
                'Organization owners and admins decide who has access and are responsible for removing people who leave.',
            ]} />
        </Section>
        <Section title="3. Only test what you are allowed to test">
            <p><strong className="text-white">Scan, monitor or check only systems that you own or have written permission to assess.</strong> Confirming ownership in the app does not replace permission that the law or a contract requires. Scanning other people’s systems without permission can be a crime. You are responsible for the scans you start and for the devices you install the agent on, including telling the people who use them.</p>
        </Section>
        <Section title="4. What is not allowed">
            <List items={[
                'Attacking, overloading or trying to get around the security of this service or anyone else’s.',
                'Trying to see another organization’s data.',
                'Adding data you have no right to use, or using the service to harm or watch people unlawfully.',
                'Reselling the service, or automating it so heavily that it affects others, without our agreement.',
            ]} />
            <p>If you find a security problem in CyberGuard AI, please report it to <Contact /> and give us time to fix it before you publish it.</p>
        </Section>
        <Section title="5. What the service does not do">
            <List items={[
                'It helps you find and manage security problems. It cannot find all of them and does not guarantee that you are secure.',
                'It is not antivirus or endpoint protection: it does not block or remove threats on your devices.',
                'AI answers, risk scores and reputation results can be wrong. Check them before you act on them.',
                'It does not certify you or prove that you meet a law or standard, and reports are not legal advice.',
            ]} />
        </Section>
        <Section title="6. Your data">
            <p>Your data stays yours. You allow us to store and process it to run the service. The <a href="/privacy" className="text-cyan-400 hover:text-cyan-300 underline">Privacy Policy</a> explains how. Keep your own copies of anything important.</p>
        </Section>
        <Section title="7. Availability and changes">
            <p>We may change, interrupt or stop parts of the service, and alerts can arrive late or not at all. Do not rely on it as your only way to notice an attack. We may limit or close accounts that break these terms or put others at risk. You can stop using the service at any time.</p>
        </Section>
        <Section title="8. Liability">
            <p>The service is provided “as is”. As far as the law allows, we give no warranties and are not liable for indirect losses, lost profits or lost data. Nothing in these terms limits liability that cannot be limited by law, or rights you have as a consumer.</p>
        </Section>
        <Section title="9. Law, changes and contact">
            <p>{COUNTRY ? `The law of ${COUNTRY} applies, unless mandatory law where you live says otherwise. ` : ''}If we change these terms in an important way, we will tell account holders before the change applies. Questions: <Contact />.</p>
        </Section>
    </>
);

const PAGES = { '/privacy': ['Privacy Policy', Privacy], '/terms': ['Terms and Conditions', Terms] };

/** The legal page at this address, or null. Readable without signing in. */
export const legalPath = (pathname) => {
    const path = pathname.replace(/\/+$/, '').toLowerCase();
    return PAGES[path] ? path : null;
};

export function LegalLinks({ className = '' }) {
    return (
        <span className={className}>
            {Object.entries(PAGES).map(([path, [title]], i) => (
                <React.Fragment key={path}>
                    {i > 0 && ' · '}
                    <a href={path} target="_blank" rel="noopener" className="text-cyan-400 hover:text-cyan-300 underline">{title}</a>
                </React.Fragment>
            ))}
        </span>
    );
}

export default function LegalPage({ path }) {
    const [title, Body] = PAGES[path];
    useEffect(() => {
        document.title = `${title} · CyberGuard AI`;
    }, [title]);
    return (
        <main className="min-h-screen bg-[#060A12] px-4 py-10">
            <article className="max-w-3xl mx-auto space-y-6 text-sm leading-relaxed text-slate-300">
                <header className="space-y-2">
                    <a href="/" className="text-xs text-cyan-400 hover:text-cyan-300">← CyberGuard AI</a>
                    <h1 className="text-2xl font-bold text-white">{title}</h1>
                    <p className="text-xs text-slate-400">Last updated: {UPDATED}</p>
                </header>
                <Body />
                <footer className="pt-5 border-t border-[#1E293B] text-xs space-y-3"><LegalLinks /><BuiltBy /></footer>
            </article>
        </main>
    );
}
