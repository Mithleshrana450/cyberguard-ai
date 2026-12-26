import React, { useEffect, useRef, useState } from 'react';
import { useTheme } from '../../context/ThemeContext';

const SHIELD = 'M100 22C122 36 142 42 160 44C163 104 146 148 100 176C54 148 37 104 40 44C58 42 78 36 100 22Z';

function currentLook(resolvedTheme) {
    const accent = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#D9B26A';
    return { accent, dark: resolvedTheme !== 'light' };
}

/**
 * The shield on the front page. A still picture shows at once; the 3D version replaces it
 * when the browser is idle. The picture stays for people who asked for less motion or who
 * save data, and when the device cannot show 3D.
 */
export default function ShieldStage({ className = '' }) {
    const hostRef = useRef(null);
    const sceneRef = useRef(null);
    const { resolvedTheme } = useTheme();
    const themeRef = useRef(resolvedTheme);
    const [live, setLive] = useState(false);

    useEffect(() => {
        const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches || navigator.connection?.saveData;
        if (calm) return undefined;
        let gone = false;
        const start = async () => {
            try {
                const { mountShield } = await import('./shieldScene');
                if (gone || !hostRef.current) return;
                sceneRef.current = mountShield(hostRef.current, currentLook(themeRef.current));
                setLive(true);
            } catch (error) {
                // The still picture stays: 3D is decoration only.
                console.warn('3D shield not available:', error?.message);
            }
        };
        const idle = window.requestIdleCallback
            ? window.requestIdleCallback(start, { timeout: 2000 })
            : window.setTimeout(start, 400);
        return () => {
            gone = true;
            if (window.cancelIdleCallback) window.cancelIdleCallback(idle);
            else window.clearTimeout(idle);
            sceneRef.current?.dispose();
            sceneRef.current = null;
        };
    }, []);

    useEffect(() => {
        themeRef.current = resolvedTheme;
        // The provider writes the theme to <html> after this effect, so read the colors one frame later.
        const frame = requestAnimationFrame(() => sceneRef.current?.setLook(currentLook(resolvedTheme)));
        return () => cancelAnimationFrame(frame);
    }, [resolvedTheme]);

    return (
        <div ref={hostRef} className={`relative ${className}`} aria-hidden="true">
            {!live && (
                <svg viewBox="0 0 200 200" className="absolute inset-0 w-full h-full" fill="none" stroke="var(--accent)">
                    <ellipse cx="100" cy="100" rx="96" ry="34" strokeWidth="1.5" transform="rotate(-24 100 100)" />
                    <ellipse cx="100" cy="100" rx="92" ry="52" strokeWidth="1" transform="rotate(38 100 100)" opacity=".6" />
                    <path d={SHIELD} fill="var(--bg-elevated)" strokeWidth="6" strokeLinejoin="round" />
                    <path d={SHIELD} fill="var(--accent)" stroke="none" transform="translate(57 57) scale(.43)" />
                </svg>
            )}
        </div>
    );
}
