import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, CheckCheck, Settings } from 'lucide-react';
import { getUnreadCount, listNotifications, markNotificationsRead } from '../../api';
import { ago } from '../network/ui';

const CHECK_EVERY = 60000;
const DOT = { critical: 'bg-red-500', high: 'bg-orange-400', medium: 'bg-amber-300', low: 'bg-cyan-400' };
const EMAIL = { pending: 'Email waiting to be sent', sent: 'Email sent', failed: 'Email could not be sent' };

export default function NotificationBell({ open, setOpen, onOpen, onSettings }) {
    const [unread, setUnread] = useState(0);
    const [items, setItems] = useState(null);
    const [more, setMore] = useState(false);
    const [error, setError] = useState('');
    const root = useRef(null);

    // The count is checked every minute while the tab is visible, and when the user comes back to it.
    useEffect(() => {
        let live = true;
        const check = () => {
            if (document.visibilityState !== 'visible') return;
            // A failed check keeps the last count; opening the list shows the error.
            getUnreadCount().then((r) => live && setUnread(r.unread)).catch(() => {});
        };
        check();
        const timer = setInterval(check, CHECK_EVERY);
        document.addEventListener('visibilitychange', check);
        return () => { live = false; clearInterval(timer); document.removeEventListener('visibilitychange', check); };
    }, []);

    const load = useCallback(async (offset) => {
        try {
            const r = await listNotifications({ offset });
            setItems((old) => (offset ? [...old, ...r.items] : r.items));
            setMore(r.more);
            setUnread(r.unread);
            setError('');
        } catch (err) {
            setError(err.message);
        }
    }, []);
    useEffect(() => { if (open) load(0); }, [open, load]);

    useEffect(() => {
        if (!open) return undefined;
        const outside = (e) => { if (!root.current?.contains(e.target)) setOpen(false); };
        const escape = (e) => { if (e.key === 'Escape') setOpen(false); };
        document.addEventListener('mousedown', outside);
        document.addEventListener('keydown', escape);
        return () => { document.removeEventListener('mousedown', outside); document.removeEventListener('keydown', escape); };
    }, [open, setOpen]);

    const read = async (ids) => {
        try {
            const r = await markNotificationsRead(ids);
            setUnread(r.unread);
            setItems((old) => old?.map((n) => (!ids || ids.includes(n.id) ? { ...n, read: true } : n)));
        } catch (err) {
            setError(err.message);
        }
    };
    const choose = (n) => {
        if (!n.read) read([n.id]);
        setOpen(false);
        onOpen(n.page, n.target_id);
    };

    return (
        <div ref={root} className="sm:relative">
            <button aria-label={unread ? `Notifications, ${unread} unread` : 'Notifications'} aria-expanded={open} onClick={() => setOpen(!open)} className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60 cursor-pointer">
                <Bell className="w-4 h-4" />
                {unread > 0 && <span className="absolute -top-0.5 -right-0.5 min-w-4 h-4 px-1 rounded-full bg-rose-600 text-white text-[10px] font-semibold leading-4 text-center">{unread > 99 ? '99+' : unread}</span>}
            </button>
            {open && (
                <div role="dialog" aria-label="Notifications" className="absolute left-3 right-3 sm:left-auto sm:right-0 mt-2 sm:w-96 bg-[#0B1120] border border-[#1E293B] rounded-xl shadow-2xl z-50">
                    <div className="flex items-center gap-1 px-3 py-2 border-b border-[#1E293B]">
                        <span className="text-xs font-semibold text-white mr-auto">Notifications</span>
                        {unread > 0 && <button onClick={() => read(null)} className="px-2 py-1 rounded text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer flex items-center gap-1"><CheckCheck className="w-3.5 h-3.5" />Mark all as read</button>}
                        <button aria-label="Notification settings" title="Notification settings" onClick={() => { setOpen(false); onSettings(); }} className="p-1.5 rounded text-slate-400 hover:text-white cursor-pointer"><Settings className="w-3.5 h-3.5" /></button>
                    </div>
                    <div className="max-h-96 overflow-y-auto p-2 space-y-1 text-xs">
                        {error && <div role="alert" className="p-2 text-red-300">{error}</div>}
                        {!items && !error && <div className="p-3 text-slate-500">Loading...</div>}
                        {items?.length === 0 && <div className="p-3 text-slate-400">Nothing yet. You are told here about alerts, incidents and requests your role works with.</div>}
                        {items?.map((n) => (
                            <button key={n.id} onClick={() => choose(n)} className={`w-full text-left p-2 rounded-lg cursor-pointer flex gap-2 hover:bg-slate-800/60 ${n.read ? '' : 'bg-cyan-500/10'}`}>
                                <span className={`mt-1 w-2 h-2 shrink-0 rounded-full ${n.read ? 'bg-slate-700' : DOT[n.severity] || 'bg-cyan-400'}`} />
                                <span className="min-w-0">
                                    <span className={`block break-words ${n.read ? 'text-slate-400' : 'text-white'}`}>{n.title}{!n.read && <span className="sr-only"> (unread)</span>}</span>
                                    <span className="block text-[10px] text-slate-500">{n.severity && `${n.severity} · `}{ago(n.time)}{EMAIL[n.email_status] && <span className={n.email_status === 'failed' ? 'text-red-300' : ''}> · {EMAIL[n.email_status]}</span>}</span>
                                </span>
                            </button>
                        ))}
                        {more && <button onClick={() => load(items.length)} className="w-full p-2 text-cyan-400 hover:text-cyan-300 cursor-pointer">Show more</button>}
                    </div>
                </div>
            )}
        </div>
    );
}
