// Every page has an address (/incidents), and so has a single record on the pages that can open one
// (/incidents/<id>). Reload, Back and shared links then lead to the same place. The backend decides what the
// person may see; an address gives no access.
import { useEffect } from 'react';

const PAGES = [
    'overview', 'assets', 'scanner', 'vulnerabilities', 'siem', 'endpoints', 'threat-intel', 'forensics', 'phishing',
    'network', 'ai-assistant', 'incidents', 'reports', 'analytics', 'team', 'admin', 'settings',
];
const RECORD_PAGES = ['vulnerabilities', 'siem', 'endpoints', 'incidents'];
// /assets/ holds the files of the built site, so the Assets page has another address.
const SEGMENTS = { assets: 'asset-inventory' };
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** {page, id} for the address bar. Unknown addresses lead to the overview. */
export function readAddress(pathname = window.location.pathname) {
    const [segment, id] = pathname.split('/').filter(Boolean);
    const page = PAGES.find((p) => (SEGMENTS[p] || p) === segment?.toLowerCase()) || 'overview';
    return { page, id: RECORD_PAGES.includes(page) && UUID.test(id || '') ? id : null };
}

function pathOf(page, id = null) {
    return `/${SEGMENTS[page] || page}${id && RECORD_PAGES.includes(page) ? `/${id}` : ''}`;
}

/** Adds the page to the history, unless it is already the current one. */
export function writeAddress(page, id = null) {
    const path = pathOf(page, id);
    if (path !== window.location.pathname) window.history.pushState(null, '', path);
}

/** Corrects the address without a new entry in the history. */
export function tidyAddress() {
    const { page, id } = readAddress();
    const path = pathOf(page, id);
    if (path !== window.location.pathname) window.history.replaceState(null, '', path);
}

/** For a page that opens records by itself: keeps the address in step with the open one. */
export function useRecordAddress(page, id) {
    useEffect(() => {
        // While another page is being opened, this one must not take the address back.
        if (readAddress().page === page) writeAddress(page, id);
    }, [page, id]);
}
