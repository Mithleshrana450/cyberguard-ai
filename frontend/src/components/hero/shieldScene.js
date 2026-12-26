// The 3D shield on the front page. This file (and three.js) is loaded on its own,
// after the sign-in box is ready: see ShieldStage.jsx.
import {
    ACESFilmicToneMapping, BackSide, BoxGeometry, Color, CubeCamera, ExtrudeGeometry, Float32BufferAttribute, Group, HalfFloatType,
    LinearMipmapLinearFilter, LinearSRGBColorSpace, Mesh, MeshBasicMaterial, PerspectiveCamera, Scene, Shape,
    SphereGeometry, TorusGeometry, WebGLCubeRenderTarget, WebGLRenderer,
} from 'three';

// Reads a color as light strength: polished metal looks far too dark otherwise.
const bright = (color) => new Color().setStyle(color, LinearSRGBColorSpace);

function shieldGeometry(depth) {
    const s = new Shape();
    s.moveTo(0, 1.35);
    s.bezierCurveTo(0.4, 1.1, 0.8, 1, 1.1, 0.95);
    s.bezierCurveTo(1.15, -0.2, 0.8, -1, 0, -1.45);
    s.bezierCurveTo(-0.8, -1, -1.15, -0.2, -1.1, 0.95);
    s.bezierCurveTo(-0.8, 1, -0.4, 1.1, 0, 1.35);
    const geometry = new ExtrudeGeometry(s, {
        depth, bevelEnabled: true, bevelSize: 0.1, bevelThickness: 0.12, bevelSegments: 6, curveSegments: 28,
    });
    geometry.translate(0, 0, -depth / 2);
    // Lighter at the top left, darker at the bottom right, like a lamp from above.
    const { position } = geometry.attributes;
    const shade = [];
    for (let i = 0; i < position.count; i += 1) {
        const light = 0.85 + (position.getY(i) - position.getX(i) * 0.6) * 0.24;
        shade.push(light, light, light);
    }
    geometry.setAttribute('color', new Float32BufferAttribute(shade, 3));
    return geometry;
}

// Light panels around the shield. They are drawn once into a small mirror image that the metal
// reflects. This is far lighter than physically based lighting, which froze slow computers for a second.
function createMirror(renderer) {
    const room = new Scene();
    // Soft light bands all around, so that flat faces shimmer while they turn.
    const walls = new SphereGeometry(12, 48, 24);
    const bands = [];
    for (let i = 0; i < walls.attributes.position.count; i += 1) {
        const [x, y, z] = [0, 1, 2].map((axis) => walls.attributes.position.getComponent(i, axis) / 12);
        const wave = 0.5 + 0.5 * Math.sin(Math.atan2(x, z) * 5 + y * 2.5 + 0.6);
        const light = 0.12 + 1.05 * wave ** 2;
        bands.push(light, light, light);
    }
    walls.setAttribute('color', new Float32BufferAttribute(bands, 3));
    const wall = new Mesh(walls, new MeshBasicMaterial({ vertexColors: true, side: BackSide, toneMapped: false }));
    room.add(wall);
    const box = new BoxGeometry(1, 1, 1);
    const panels = [0, 1, 2, 3, 4].map((i) => {
        const panel = new Mesh(box, new MeshBasicMaterial({ toneMapped: false }));
        panel.scale.set(i % 2 ? 1 : 7, i % 2 ? 7 : 1, 0.2);
        panel.position.set(Math.cos(i * 2.1) * 6, i % 2 ? 0 : 5 - i, Math.sin(i * 2.1) * 6);
        panel.lookAt(0, 0, 0);
        room.add(panel);
        return panel;
    });
    const target = new WebGLCubeRenderTarget(64, {
        type: HalfFloatType, generateMipmaps: true, minFilter: LinearMipmapLinearFilter,
    });
    const eye = new CubeCamera(0.1, 20, target);
    return {
        texture: target.texture,
        paint(accent, dark) {
            wall.material.color.copy(bright(dark ? '#e8dcc4' : '#ffffff'));
            ['#ffffff', accent, '#ffffff', accent, '#fff4dc'].forEach((color, i) => {
                panels[i].material.color.copy(bright(color)).multiplyScalar(i ? 3 : 6);
            });
            eye.update(renderer, room);
        },
        dispose() {
            target.dispose();
            box.dispose();
            walls.dispose();
            wall.material.dispose();
            panels.forEach((panel) => panel.material.dispose());
        },
    };
}

/** Draws the turning shield inside `host`. Throws when the device cannot show 3D. */
export function mountShield(host, { accent, dark }) {
    const renderer = new WebGLRenderer({ antialias: true, alpha: true });
    const canvas = renderer.domElement;
    canvas.setAttribute('aria-hidden', 'true');
    canvas.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;cursor:grab;touch-action:pan-y';
    renderer.toneMapping = ACESFilmicToneMapping;

    const scene = new Scene();
    const camera = new PerspectiveCamera(33, 1, 0.1, 50);
    const group = new Group();
    scene.add(group);

    const mirror = createMirror(renderer);
    const metal = new MeshBasicMaterial({ envMap: mirror.texture, vertexColors: true });
    const face = new MeshBasicMaterial({ envMap: mirror.texture, vertexColors: true, color: bright('#14110c') });
    const back = new Mesh(shieldGeometry(0.12), metal);
    back.scale.set(1.12, 1.12, 1);
    const emblem = new Mesh(shieldGeometry(0.5), metal);
    emblem.scale.set(0.45, 0.45, 1); // full depth, so that it stands out of the shield
    const ringMetal = new MeshBasicMaterial({ envMap: mirror.texture });
    const rings = [0, 1, 2].map(
        (i) => new Mesh(new TorusGeometry(1.95 + i * 0.2, 0.022 + i * 0.008, 12, 140), ringMetal),
    );
    group.add(back, new Mesh(shieldGeometry(0.3), face), emblem, ...rings);

    let time = 0;
    let last = 0;
    let frame = 0;
    let visible = false;
    let turnX = 0.05;
    let turnY = 0.25;
    let drag = null;

    const draw = () => {
        rings.forEach((ring, i) => {
            ring.rotation.x = 1.2 + time * (0.25 + i * 0.12);
            ring.rotation.y = i + time * 0.2;
        });
        group.rotation.set(turnX, turnY + Math.sin(time * 0.5) * 0.55, 0);
        renderer.render(scene, camera);
    };
    const tick = (now) => {
        time += Math.min(0.05, (now - last) / 1000);
        last = now;
        draw();
        frame = requestAnimationFrame(tick);
    };
    const setVisible = (next) => {
        if (next === visible) return;
        visible = next;
        cancelAnimationFrame(frame);
        if (visible) {
            last = performance.now();
            frame = requestAnimationFrame(tick);
        }
    };
    const resize = () => {
        const { clientWidth: w, clientHeight: h } = host;
        if (!w || !h) return;
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        // Move back on narrow areas so that the rings always fit.
        camera.position.z = 8.6 / Math.min(1, w / h);
        camera.updateProjectionMatrix();
        draw();
    };
    const setLook = (look) => {
        // Half way to the true color keeps the gold rich instead of pale.
        metal.color.copy(bright(look.accent)).lerp(new Color(look.accent), 0.5);
        ringMetal.color.copy(metal.color);
        mirror.paint(look.accent, look.dark);
        draw();
    };

    canvas.addEventListener('pointerdown', (e) => {
        drag = { x: e.clientX, y: e.clientY, turnX, turnY };
        canvas.setPointerCapture(e.pointerId);
        canvas.style.cursor = 'grabbing';
    });
    canvas.addEventListener('pointermove', (e) => {
        if (!drag) return;
        turnY = drag.turnY + (e.clientX - drag.x) * 0.01;
        turnX = Math.max(-0.7, Math.min(0.7, drag.turnX + (e.clientY - drag.y) * 0.006));
    });
    const drop = () => {
        drag = null;
        canvas.style.cursor = 'grab';
    };
    canvas.addEventListener('pointerup', drop);
    canvas.addEventListener('pointercancel', drop);

    setLook({ accent, dark });
    host.appendChild(canvas);
    resize();
    const sizeWatch = new ResizeObserver(resize);
    sizeWatch.observe(host);
    const viewWatch = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting));
    viewWatch.observe(host);

    return {
        setLook,
        dispose() {
            setVisible(false);
            sizeWatch.disconnect();
            viewWatch.disconnect();
            group.children.forEach((mesh) => mesh.geometry.dispose());
            metal.dispose();
            ringMetal.dispose();
            face.dispose();
            mirror.dispose();
            renderer.dispose();
            renderer.forceContextLoss();
            canvas.remove();
        },
    };
}
