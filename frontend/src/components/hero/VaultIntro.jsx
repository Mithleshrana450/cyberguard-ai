import React, { useEffect, useRef } from 'react';

const SECONDS = 2.4;
const DOOR = 127 / 360; // radius of the door, as part of the drawing's width

/** 0 before `from`, 1 after `to`, with a soft start and end. */
const ease = (t, from, to) => {
    const v = Math.max(0, Math.min(1, (t - from) / (to - from)));
    return v * v * (3 - 2 * v);
};

export const wantsStill = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/**
 * The vault door that opens onto the dashboard after a sign-in. Decoration only: the dashboard is already
 * running behind it. A click, a key or the end of the animation removes it, and so does a timer, because
 * a browser stops animations in a hidden tab.
 */
export default function VaultIntro({ onDone }) {
    const root = useRef(null);
    const done = useRef(onDone);
    done.current = onDone;

    useEffect(() => {
        const el = root.current;
        const part = (name) => el.querySelector(`[data-part="${name}"]`);
        const [wall, vault, door, ring, wheel, skip] = ['wall', 'vault', 'door', 'ring', 'wheel', 'skip'].map(part);
        const bolts = [...el.querySelectorAll('[data-part="bolt"]')];
        const size = vault.offsetWidth;
        const corner = Math.hypot(window.innerWidth, window.innerHeight) / 2;
        const finish = () => done.current();

        const draw = (t) => {
            ring.style.strokeDashoffset = 1018 * (1 - ease(t, 0.02, 0.2));
            wheel.setAttribute('transform', `rotate(${300 * ease(t, 0.18, 0.44)} 180 180)`);
            bolts.forEach((b) => b.setAttribute('transform', `translate(0 ${34 * ease(t, 0.4, 0.56)})`));
            door.style.transform = `rotateY(${-118 * ease(t, 0.55, 0.86)}deg)`;
            const near = ease(t, 0.76, 1);
            vault.style.transform = `scale(${1 + near * 1.5})`;
            vault.style.opacity = 1 - ease(t, 0.86, 1);
            skip.style.opacity = 1 - ease(t, 0.7, 0.8);
            const hole = size * DOOR + near * (corner - size * DOOR);
            const mask = `radial-gradient(circle at center, transparent ${hole}px, #000 ${hole + 1}px)`;
            wall.style.webkitMaskImage = mask;
            wall.style.maskImage = mask;
        };

        let frame = 0;
        let last = 0;
        let t = 0;
        const step = (now) => {
            // The dashboard loads at the same time: after a slow frame the door goes on, it does not jump.
            t = Math.min(1, t + Math.min(50, last ? now - last : 0) / (SECONDS * 1000));
            last = now;
            draw(t);
            if (t < 1) frame = requestAnimationFrame(step);
            else finish();
        };
        draw(0);
        frame = requestAnimationFrame(step);

        const timer = setTimeout(finish, SECONDS * 1000 + 2000);
        const onKey = (e) => { if (!e.repeat) finish(); }; // a held Enter from the sign-in form is not a skip
        window.addEventListener('keydown', onKey);
        return () => {
            cancelAnimationFrame(frame);
            clearTimeout(timer);
            window.removeEventListener('keydown', onKey);
        };
    }, []);

    return (
        <div ref={root} className="cg-vault" onClick={onDone} aria-hidden="true">
            <div data-part="wall" className="cg-vault-wall" />
            <div data-part="vault" className="cg-vault-frame">
                <svg viewBox="0 0 360 360" fill="none">
                    <circle cx="180" cy="180" r="151" stroke="var(--bg-elevated)" strokeWidth="46" />
                    <circle cx="180" cy="180" r="173" stroke="var(--border-strong)" strokeWidth="3" />
                    <circle cx="180" cy="180" r="129" stroke="var(--border-strong)" strokeWidth="3" />
                    {Array.from({ length: 24 }, (_, i) => <circle key={i} cx="180" cy="29" r="3.5" fill="var(--border-strong)" transform={`rotate(${i * 15} 180 180)`} />)}
                    <circle data-part="ring" cx="180" cy="180" r="162" stroke="var(--accent-hover)" strokeWidth="6" strokeDasharray="1018" strokeDashoffset="1018" transform="rotate(-90 180 180)" />
                </svg>
                <div data-part="door" className="cg-vault-door">
                    <div className="cg-vault-back" />
                    {[-18, -12, -6].map((z) => <div key={z} className="cg-vault-edge" style={{ transform: `translateZ(${z}px)` }} />)}
                    <svg viewBox="0 0 360 360" fill="none" style={{ backfaceVisibility: 'hidden' }}>
                        <defs>
                            <linearGradient id="cg-vault-metal" x1="0" y1="0" x2="1" y2="1">
                                <stop offset="0" stopColor="var(--accent-hover)" />
                                <stop offset="0.45" stopColor="var(--accent)" />
                                <stop offset="1" stopColor="var(--cg-metal-dark)" />
                            </linearGradient>
                        </defs>
                        {Array.from({ length: 8 }, (_, i) => (
                            <g key={i} transform={`rotate(${i * 45 + 22.5} 180 180)`}>
                                <rect data-part="bolt" x="170" y="34" width="20" height="44" rx="4" fill="var(--accent-hover)" stroke="var(--cg-metal-dark)" strokeWidth="2" />
                            </g>
                        ))}
                        <circle cx="180" cy="180" r="127" fill="url(#cg-vault-metal)" stroke="var(--accent-hover)" strokeWidth="2" />
                        <circle cx="180" cy="180" r="100" fill="var(--bg-elevated)" stroke="var(--border-strong)" strokeWidth="6" />
                        <circle cx="180" cy="180" r="82" stroke="var(--border-subtle)" strokeWidth="2" />
                        <g data-part="wheel" stroke="var(--accent)" strokeWidth="11" strokeLinecap="round">
                            <circle cx="180" cy="180" r="44" />
                            <path d="M180 112V248M121 146L239 214M121 214L239 146" />
                            <circle cx="180" cy="180" r="15" fill="var(--accent-hover)" stroke="none" />
                        </g>
                    </svg>
                </div>
            </div>
            <span data-part="skip" className="cg-vault-skip">Click or press a key to skip</span>
        </div>
    );
}
