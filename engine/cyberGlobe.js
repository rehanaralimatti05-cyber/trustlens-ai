/**
 * TrustLens AI 2.0 — Live Cyber-Hacker HUD & HD Continuously Rotating 3D Globe
 * Zero-dependency, HiDPI (Retina/HD) HTML5 Canvas:
 *  - Subtle cascading hex/binary matrix streams (hacker terminal feel)
 *  - Perspective cyber floor grid with smooth forward motion
 *  - Tactical rotating HUD reticle rings & radar sweep around the globe
 *  - Continuously rotating 3D dotted Earth with glowing arcs & 3 orbital rings
 */
(function (root) {
  "use strict";

  const LAND_PATCHES = [
    [54, -108, 16, 26], [42, -98, 13, 22], [30, -96, 10, 14], [21, -101, 7, 7], [63, -148, 7, 14],
    [72, -42, 8, 14],
    [-6, -60, 14, 15], [-20, -56, 13, 12], [-37, -65, 12, 8], [-49, -70, 7, 4],
    [50, 14, 10, 18], [60, 18, 8, 13], [43, 0, 5, 9], [55, 36, 9, 14],
    [20, 14, 13, 22], [5, 22, 12, 16], [-12, 24, 13, 11], [-26, 24, 9, 8],
    [24, 46, 8, 10], [38, 66, 11, 20], [58, 92, 14, 42], [36, 106, 12, 20],
    [21, 79, 11, 9], [14, 102, 8, 8], [-2, 114, 6, 12],
    [37, 136, 6, 6],
    [-25, 134, 11, 18]
  ];

  function isLand(latDeg, lonDeg) {
    for (let i = 0; i < LAND_PATCHES.length; i++) {
      const p = LAND_PATCHES[i];
      const dLat = (latDeg - p[0]) / p[2];
      const dLon = (lonDeg - p[1]) / p[3];
      if (dLat * dLat + dLon * dLon <= 1.0) return true;
    }
    return false;
  }

  function buildSpherePoints() {
    const pts = [];
    const latStep = 3.0;
    for (let lat = -78; lat <= 78; lat += latStep) {
      const radLat = (lat * Math.PI) / 180;
      const cosLat = Math.cos(radLat);
      const sinLat = Math.sin(radLat);
      const count = Math.max(10, Math.round(104 * cosLat));
      for (let i = 0; i < count; i++) {
        const lon = -180 + (360 * i) / count;
        const radLon = (lon * Math.PI) / 180;
        const land = isLand(lat, lon);
        if (!land && (i % 3 !== 0 || Math.round(lat / latStep) % 2 !== 0)) continue;
        pts.push({
          x: cosLat * Math.cos(radLon),
          y: sinLat,
          z: cosLat * Math.sin(radLon),
          land: land
        });
      }
    }
    return pts;
  }

  const BEACONS = [
    { lat: 20.5, lon: 78.9 },
    { lat: 37.7, lon: -122.4 },
    { lat: 40.7, lon: -74.0 },
    { lat: 51.5, lon: -0.1 },
    { lat: 1.3, lon: 103.8 },
    { lat: 35.6, lon: 139.6 },
    { lat: -33.8, lon: 151.2 }
  ].map((b) => {
    const la = (b.lat * Math.PI) / 180;
    const lo = (b.lon * Math.PI) / 180;
    return {
      x: Math.cos(la) * Math.cos(lo),
      y: Math.sin(la),
      z: Math.cos(la) * Math.sin(lo)
    };
  });

  const HEX_CHARS = "010101ABCDEF019F8E";

  function initCyberGlobe(canvasId) {
    const canvas = document.getElementById(canvasId || "cyberGlobeCanvas");
    if (!canvas) return null;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;

    const points = buildSpherePoints();
    let width = 0;
    let height = 0;
    let dpr = 1;
    let angle = 0;
    let gridOffset = 0;
    let lastTs = performance.now();
    let rafId = null;
    let drops = [];

    function initMatrixColumns() {
      const colStep = 44;
      const cols = Math.ceil(width / colStep);
      drops = [];
      for (let i = 0; i < cols; i++) {
        drops.push({
          x: i * colStep + 14,
          y: Math.random() * height,
          speed: 28 + Math.random() * 42,
          len: 6 + Math.floor(Math.random() * 8),
          seed: Math.floor(Math.random() * 1000)
        });
      }
    }

    function resize() {
      // True 4K / Ultra-HD supersampling (minimum 2x, native up to 4x HiDPI)
      dpr = Math.min(Math.max(window.devicePixelRatio || 1, 2), 4);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.imageSmoothingEnabled = true;
      ctx.imageSmoothingQuality = "high";
      initMatrixColumns();
    }

    resize();
    window.addEventListener("resize", resize);

    function project(px, py, pz, rotY, tiltX, cx, cy, radius) {
      const cosY = Math.cos(rotY);
      const sinY = Math.sin(rotY);
      const x1 = px * cosY - pz * sinY;
      const z1 = px * sinY + pz * cosY;

      const cosX = Math.cos(tiltX);
      const sinX = Math.sin(tiltX);
      const y2 = py * cosX - z1 * sinX;
      const z2 = py * sinX + z1 * cosX;

      return { sx: cx + x1 * radius, sy: cy - y2 * radius, z: z2 };
    }

    function drawPerspectiveFloor(isLight) {
      const horizonY = height * 0.78;
      const floorH = height - horizonY;
      if (floorH <= 20) return;

      ctx.save();
      const baseColor = isLight ? "14, 116, 244" : "0, 210, 255";
      const alphaScale = isLight ? 0.14 : 0.24;

      // Horizon glow line
      const hg = ctx.createLinearGradient(0, horizonY, width, horizonY);
      hg.addColorStop(0, `rgba(${baseColor}, 0)`);
      hg.addColorStop(0.5, `rgba(${baseColor}, ${alphaScale * 2.2})`);
      hg.addColorStop(1, `rgba(${baseColor}, 0)`);
      ctx.strokeStyle = hg;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(0, horizonY);
      ctx.lineTo(width, horizonY);
      ctx.stroke();

      // Horizontal perspective lines moving smoothly toward viewer
      const rows = 8;
      for (let i = 0; i < rows; i++) {
        const t = ((i + gridOffset) % rows) / rows;
        const y = horizonY + Math.pow(t, 1.85) * floorH;
        ctx.strokeStyle = `rgba(${baseColor}, ${(t * alphaScale).toFixed(3)})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }

      // Radiating perspective meridian lines
      const vanishX = width * 0.56;
      const cols = 16;
      for (let c = -cols; c <= cols; c++) {
        const bottomX = vanishX + c * (width / 10);
        ctx.strokeStyle = `rgba(${baseColor}, ${(alphaScale * 0.55).toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(vanishX + c * 22, horizonY);
        ctx.lineTo(bottomX, height);
        ctx.stroke();
      }
      ctx.restore();
    }

    function drawMatrixRain(dt, now, isLight) {
      ctx.save();
      ctx.font = "600 11px 'JetBrains Mono', monospace";
      const colorBase = isLight ? "2, 132, 199" : "0, 224, 255";
      const maxAlpha = isLight ? 0.10 : 0.16;

      for (let i = 0; i < drops.length; i++) {
        const d = drops[i];
        d.y += d.speed * dt;
        if (d.y - d.len * 16 > height) {
          d.y = -20;
        }
        for (let k = 0; k < d.len; k++) {
          const cy = d.y - k * 15;
          if (cy < 0 || cy > height) continue;
          const fade = (1 - k / d.len) * maxAlpha;
          const idx = Math.floor(now * 0.004 + d.seed + k * 3) % HEX_CHARS.length;
          ctx.fillStyle = k === 0
            ? `rgba(16, 185, 129, ${(fade * 1.9).toFixed(3)})`
            : `rgba(${colorBase}, ${fade.toFixed(3)})`;
          ctx.fillText(HEX_CHARS[idx], d.x, cy);
        }
      }
      ctx.restore();
    }

    function drawTacticalHudRings(cx, cy, radius, rot, isLight) {
      ctx.save();
      ctx.translate(cx, cy);
      const c1 = isLight ? "rgba(2, 132, 199, 0.22)" : "rgba(0, 210, 255, 0.34)";
      const c2 = isLight ? "rgba(16, 185, 129, 0.18)" : "rgba(16, 185, 129, 0.28)";

      // Outer dashed tactical ring (counter-rotating)
      ctx.save();
      ctx.rotate(-rot * 0.55);
      ctx.setLineDash([14, 10, 4, 10]);
      ctx.strokeStyle = c1;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(0, 0, radius * 1.19, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // Segmented inner HUD ticks
      ctx.save();
      ctx.rotate(rot * 0.35);
      ctx.strokeStyle = c2;
      ctx.lineWidth = 1.6;
      for (let a = 0; a < 24; a++) {
        const ang = (a * Math.PI * 2) / 24;
        const r1 = radius * 1.07;
        const r2 = radius * (a % 3 === 0 ? 1.13 : 1.10);
        ctx.beginPath();
        ctx.moveTo(Math.cos(ang) * r1, Math.sin(ang) * r1);
        ctx.lineTo(Math.cos(ang) * r2, Math.sin(ang) * r2);
        ctx.stroke();
      }
      ctx.restore();

      // Subtle live radar sweep cone
      ctx.save();
      ctx.rotate(rot * 1.15);
      const sweep = ctx.createRadialGradient(0, 0, radius * 0.1, 0, 0, radius * 1.18);
      sweep.addColorStop(0, "rgba(0, 224, 255, 0.0)");
      sweep.addColorStop(1, isLight ? "rgba(2, 132, 199, 0.08)" : "rgba(0, 224, 255, 0.12)");
      ctx.fillStyle = sweep;
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.arc(0, 0, radius * 1.18, -0.22, 0.22);
      ctx.closePath();
      ctx.fill();
      ctx.restore();

      ctx.restore();
    }

    function drawOrbitalRing(cx, cy, radius, tiltA, tiltB, pulseAngle, colorRgba) {
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(tiltA);
      ctx.scale(1, tiltB);
      ctx.beginPath();
      ctx.arc(0, 0, radius, 0, Math.PI * 2);
      ctx.strokeStyle = colorRgba;
      ctx.lineWidth = 1.3;
      ctx.stroke();

      const ox = Math.cos(pulseAngle) * radius;
      const oy = Math.sin(pulseAngle) * radius;
      const g = ctx.createRadialGradient(ox, oy, 0, ox, oy, 11);
      g.addColorStop(0, "rgba(255, 255, 255, 0.98)");
      g.addColorStop(0.35, "rgba(0, 224, 255, 0.88)");
      g.addColorStop(1, "rgba(0, 224, 255, 0)");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(ox, oy, 11, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    function render(now) {
      const dt = Math.min((now - lastTs) / 1000, 0.05);
      lastTs = now;
      angle += dt * 0.36;
      gridOffset = (gridOffset + dt * 0.65) % 8;

      ctx.clearRect(0, 0, width, height);

      const isLogin = document.body.classList.contains("login-mode");
      const isLight = document.documentElement.getAttribute("data-theme") === "light";

      // Live 4K cyber-hacker backdrop layers (matrix rain + perspective floor grid + live HUD telemetry)
      drawMatrixRain(dt, now, isLight);
      drawPerspectiveFloor(isLight);

      // Subtle hacker-terminal system telemetry readout (bottom-right, honest local status only)
      if (width > 960 && !isLight) {
        ctx.save();
        ctx.font = "600 11px 'JetBrains Mono', monospace";
        const hudLines = [
          `[SYS] TRUSTLENS_CORE :: 4K ON-DEVICE ACTIVE`,
          `[SEC] HEURISTIC_RULES :: 17+ LOADED`,
          `[NET] PRIVACY_MODE   :: LOCAL-ONLY / ZERO-CLOUD`,
          `[ROT] GLOBE_AZIMUTH  :: ${((angle * 57.2958) % 360).toFixed(1).padStart(5, "0")} DEG`
        ];
        const baseX = width - 355;
        const baseY = height - 96;
        ctx.fillStyle = "rgba(0, 224, 255, 0.45)";
        for (let i = 0; i < hudLines.length; i++) {
          ctx.fillText(hudLines[i], baseX, baseY + i * 16);
        }
        ctx.restore();
      }

      const minDim = Math.min(width, height);
      const radius = isLogin
        ? Math.max(190, Math.min(minDim * 0.37, 330))
        : Math.max(180, Math.min(minDim * 0.36, 310));
      const cx = isLogin
        ? (width > 900 ? width * 0.72 : width * 0.5)
        : (width > 960 ? width * 0.77 : width * 0.5);
      const cy = isLogin
        ? (width > 900 ? height * 0.50 : height * 0.88)
        : height * 0.50;
      const tiltX = 0.26;
      const masterAlpha = isLight ? 0.28 : 0.94;

      ctx.save();
      ctx.globalAlpha = masterAlpha;

      // Outer atmospheric glow
      const halo = ctx.createRadialGradient(cx, cy, radius * 0.25, cx, cy, radius * 1.38);
      halo.addColorStop(0, "rgba(0, 194, 255, 0.26)");
      halo.addColorStop(0.62, "rgba(14, 116, 244, 0.16)");
      halo.addColorStop(0.86, "rgba(0, 210, 255, 0.08)");
      halo.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.38, 0, Math.PI * 2);
      ctx.fill();

      // Tactical hacker HUD targeting rings & radar sweep on both Login & Dashboard
      drawTacticalHudRings(cx, cy, radius, angle, isLight);

      // Core dark sphere fill
      const core = ctx.createRadialGradient(cx - radius * 0.22, cy - radius * 0.22, radius * 0.1, cx, cy, radius);
      core.addColorStop(0, "rgba(10, 36, 82, 0.52)");
      core.addColorStop(0.75, "rgba(4, 14, 34, 0.72)");
      core.addColorStop(1, "rgba(0, 190, 255, 0.28)");
      ctx.fillStyle = core;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fill();

      // Sphere rim
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(0, 220, 255, 0.50)";
      ctx.lineWidth = 1.5;
      ctx.stroke();

      // Rotating 3D dotted continents
      for (let i = 0; i < points.length; i++) {
        const pt = points[i];
        const p = project(pt.x, pt.y, pt.z, angle, tiltX, cx, cy, radius);
        if (p.z < -0.15) {
          if (!pt.land) continue;
          ctx.fillStyle = "rgba(30, 110, 210, 0.16)";
          ctx.fillRect(p.sx, p.sy, 1.3, 1.3);
        } else {
          const depth = (p.z + 0.15) / 1.15;
          if (pt.land) {
            const dotR = 1.2 + depth * 1.45;
            const alpha = 0.34 + depth * 0.66;
            ctx.fillStyle = `rgba(56, 220, 255, ${alpha.toFixed(2)})`;
            ctx.beginPath();
            ctx.arc(p.sx, p.sy, dotR, 0, Math.PI * 2);
            ctx.fill();
          } else {
            ctx.fillStyle = `rgba(59, 130, 246, ${(0.09 + depth * 0.18).toFixed(2)})`;
            ctx.fillRect(p.sx, p.sy, 1.2, 1.2);
          }
        }
      }

      // Glowing beacon nodes & intercept arcs
      const projectedBeacons = BEACONS.map((b) => project(b.x, b.y, b.z, angle, tiltX, cx, cy, radius));
      ctx.lineWidth = 1.15;
      for (let i = 0; i < projectedBeacons.length; i++) {
        const a = projectedBeacons[i];
        if (a.z <= 0.05) continue;
        const pulse = 0.72 + 0.28 * Math.sin(now * 0.0045 + i * 1.4);
        const bg = ctx.createRadialGradient(a.sx, a.sy, 0, a.sx, a.sy, 10 * pulse);
        bg.addColorStop(0, "rgba(255, 255, 255, 0.98)");
        bg.addColorStop(0.35, "rgba(0, 224, 255, 0.88)");
        bg.addColorStop(1, "rgba(0, 224, 255, 0)");
        ctx.fillStyle = bg;
        ctx.beginPath();
        ctx.arc(a.sx, a.sy, 10 * pulse, 0, Math.PI * 2);
        ctx.fill();

        const next = projectedBeacons[(i + 1) % projectedBeacons.length];
        if (next.z > 0.05) {
          const mx = (a.sx + next.sx) * 0.5;
          const my = (a.sy + next.sy) * 0.5 - 26;
          ctx.beginPath();
          ctx.moveTo(a.sx, a.sy);
          ctx.quadraticCurveTo(mx, my, next.sx, next.sy);
          ctx.strokeStyle = "rgba(0, 224, 255, 0.42)";
          ctx.stroke();
        }
      }

      // 3 Glowing Tilted Orbital Rings
      drawOrbitalRing(cx, cy, radius * 1.18, -0.32, 0.34, angle * 1.55, "rgba(0, 224, 255, 0.48)");
      drawOrbitalRing(cx, cy, radius * 1.26, 0.42, 0.28, -angle * 1.2 + 2.1, "rgba(59, 130, 246, 0.40)");
      drawOrbitalRing(cx, cy, radius * 1.11, 0.06, 0.24, angle * 1.95 + 4.2, "rgba(16, 185, 129, 0.34)");

      ctx.restore();
      rafId = window.requestAnimationFrame(render);
    }

    rafId = window.requestAnimationFrame(render);

    return {
      stop: function () {
        if (rafId) window.cancelAnimationFrame(rafId);
      }
    };
  }

  root.TrustLensCyberGlobe = { initCyberGlobe };
})(typeof globalThis !== "undefined" ? globalThis : window);
