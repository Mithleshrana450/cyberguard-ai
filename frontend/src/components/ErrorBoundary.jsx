import React from 'react';

/** Keeps the rest of the site working when one page fails: shows a message instead of a white screen. */
export default class ErrorBoundary extends React.Component {
    state = { failed: false };

    static getDerivedStateFromError() {
        return { failed: true };
    }

    componentDidCatch(error, info) {
        console.error('This page could not be shown:', error, info?.componentStack);
    }

    render() {
        if (!this.state.failed) return this.props.children;
        const button = 'px-3 py-1.5 rounded-lg border border-[#1E293B] text-xs text-slate-200 hover:border-cyan-500 cursor-pointer';
        return (
            <div role="alert" className="m-4 mx-auto max-w-xl bg-[#0B1120] border border-[#1E293B] rounded-xl p-6 space-y-3">
                <div className="text-sm font-semibold text-white">This page could not be shown</div>
                <p className="text-xs text-slate-400">Something went wrong in your browser. Your data is safe. Reload the page, and contact the site's administrator if it keeps happening.</p>
                <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => window.location.reload()} className={button}>Reload</button>
                    {this.props.onHome && <button type="button" onClick={this.props.onHome} className={button}>Back to overview</button>}
                </div>
            </div>
        );
    }
}
