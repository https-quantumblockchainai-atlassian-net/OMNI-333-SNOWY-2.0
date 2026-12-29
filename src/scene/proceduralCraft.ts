import * as THREE from 'three';
import type { GuardianProfile } from '../types.ts';

export interface DisposableTracker {
  geometries: THREE.BufferGeometry[];
  materials: THREE.Material[];
  textures: THREE.Texture[];
}

export function createTracker(): DisposableTracker {
  return { geometries: [], materials: [], textures: [] };
}

export function trackGeo<T extends THREE.BufferGeometry>(t: DisposableTracker, g: T): T {
  t.geometries.push(g);
  return g;
}

export function trackMat<T extends THREE.Material>(t: DisposableTracker, m: T): T {
  t.materials.push(m);
  return m;
}

export function trackTex<T extends THREE.Texture>(t: DisposableTracker, tex: T): T {
  t.textures.push(tex);
  return tex;
}

export function disposeTracker(t: DisposableTracker): void {
  for (const g of t.geometries) g.dispose();
  for (const m of t.materials) m.dispose();
  for (const tex of t.textures) tex.dispose();
  t.geometries.length = 0;
  t.materials.length = 0;
  t.textures.length = 0;
}

// ---------------------------------------------------------------------------
// PROCEDURAL CANVAS TEXTURES (ZERO EXTERNAL 404 ASSETS)
// ---------------------------------------------------------------------------
export function createBrushedMetalTexture(t: DisposableTracker): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#7c8496';
    ctx.fillRect(0, 0, 256, 256);
    for (let i = 0; i < 650; i++) {
      const y = Math.random() * 256;
      const alpha = 0.04 + Math.random() * 0.1;
      ctx.strokeStyle = i % 2 === 0 ? `rgba(255,255,255,${alpha})` : `rgba(10,16,32,${alpha})`;
      ctx.lineWidth = 0.6 + Math.random() * 1.4;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(256, y + (Math.random() - 0.5) * 4);
      ctx.stroke();
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(2, 2);
  return trackTex(t, tex);
}

export function createSovereignCircuitTexture(t: DisposableTracker): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#0b1224';
    ctx.fillRect(0, 0, 512, 512);

    // Subtle geometric lattice lines
    ctx.strokeStyle = 'rgba(214, 174, 88, 0.22)';
    ctx.lineWidth = 1.5;
    for (let x = 32; x < 512; x += 64) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, 512);
      ctx.stroke();
    }
    for (let y = 32; y < 512; y += 64) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(512, y);
      ctx.stroke();
    }

    // Glowing golden circuit traces & sovereign glyph rings
    ctx.strokeStyle = 'rgba(245, 198, 92, 0.55)';
    ctx.lineWidth = 2;
    for (let i = 0; i < 18; i++) {
      const sx = (i * 53) % 480 + 16;
      const sy = (i * 89) % 480 + 16;
      ctx.beginPath();
      ctx.moveTo(sx, sy);
      ctx.lineTo(sx + 48, sy);
      ctx.lineTo(sx + 64, sy + 16);
      ctx.stroke();
      ctx.fillStyle = 'rgba(56, 189, 248, 0.65)';
      ctx.beginPath();
      ctx.arc(sx, sy, 3.2, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  return trackTex(t, tex);
}

export function createContactShadowTexture(t: DisposableTracker): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(64, 64, 8, 64, 64, 62);
    grad.addColorStop(0, 'rgba(0, 0, 0, 0.68)');
    grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.25)');
    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 128, 128);
  }
  const tex = new THREE.CanvasTexture(canvas);
  return trackTex(t, tex);
}

// ---------------------------------------------------------------------------
// 1. CENTRAL SENTIENT CONSTELLATION ORRERY (10-PART COMPOSITE GROUP)
// ---------------------------------------------------------------------------
export interface ConstellationCoreRefs {
  group: THREE.Group;
  ringA: THREE.Mesh;
  ringB: THREE.Mesh;
  ringC: THREE.Mesh;
  crystal: THREE.Mesh;
  innerHeart: THREE.Mesh;
  pillarNodes: THREE.Group;
}

export function createConstellationCore(
  t: DisposableTracker,
  brushedTex: THREE.CanvasTexture,
  circuitTex: THREE.CanvasTexture,
  shadowTex: THREE.CanvasTexture,
): ConstellationCoreRefs {
  const group = new THREE.Group();
  group.name = 'SentientConstellationCore';

  const obsidianMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0x0d152a,
      map: circuitTex,
      roughnessMap: brushedTex,
      roughness: 0.42,
      metalness: 0.65,
    }),
  );

  const brassMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xd9a84e,
      roughnessMap: brushedTex,
      roughness: 0.28,
      metalness: 0.88,
    }),
  );

  const cyanTrimMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0x38bdf8,
      emissive: 0x0ea5e9,
      emissiveIntensity: 0.9,
      roughness: 0.25,
      metalness: 0.5,
    }),
  );

  // Grounded contact shadow disc
  const shadowPlane = new THREE.Mesh(
    trackGeo(t, new THREE.PlaneGeometry(0.95, 0.95)),
    trackMat(
      t,
      new THREE.MeshBasicMaterial({
        map: shadowTex,
        transparent: true,
        depthWrite: false,
      }),
    ),
  );
  shadowPlane.rotation.x = -Math.PI / 2;
  shadowPlane.position.y = -0.34;
  group.add(shadowPlane);

  // Octagonal obsidian base plinth
  const basePlinth = new THREE.Mesh(trackGeo(t, new THREE.CylinderGeometry(0.28, 0.34, 0.08, 8)), obsidianMat);
  basePlinth.position.y = -0.3;
  group.add(basePlinth);

  // Lathed sovereign brass collar
  const collarPoints = [
    new THREE.Vector2(0.18, 0.0),
    new THREE.Vector2(0.22, 0.03),
    new THREE.Vector2(0.15, 0.07),
    new THREE.Vector2(0.12, 0.11),
    new THREE.Vector2(0.16, 0.14),
  ];
  const collar = new THREE.Mesh(trackGeo(t, new THREE.LatheGeometry(collarPoints, 24)), brassMat);
  collar.position.y = -0.26;
  group.add(collar);

  // Base cyan telemetry ring
  const baseGlowRing = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.24, 0.008, 12, 48)), cyanTrimMat);
  baseGlowRing.rotation.x = Math.PI / 2;
  baseGlowRing.position.y = -0.255;
  group.add(baseGlowRing);

  // Three nested gimbal rings representing PQC + Formal Verification + TLS 1.3
  const ringA = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.25, 0.011, 16, 64)), brassMat);
  ringA.position.y = 0.08;
  group.add(ringA);

  const ringB = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.2, 0.009, 16, 56)), cyanTrimMat);
  ringB.position.y = 0.08;
  ringB.rotation.x = Math.PI / 3;
  group.add(ringB);

  const ringC = new THREE.Mesh(
    trackGeo(t, new THREE.TorusGeometry(0.155, 0.007, 14, 48)),
    trackMat(
      t,
      new THREE.MeshStandardMaterial({
        color: 0xf59e0b,
        emissive: 0xb45309,
        emissiveIntensity: 0.7,
        roughness: 0.25,
        metalness: 0.8,
      }),
    ),
  );
  ringC.position.y = 0.08;
  ringC.rotation.y = Math.PI / 4;
  group.add(ringC);

  // Outer translucent crystal octahedron
  const crystal = new THREE.Mesh(
    trackGeo(t, new THREE.OctahedronGeometry(0.105, 0)),
    trackMat(
      t,
      new THREE.MeshPhysicalMaterial({
        color: 0x93c5fd,
        emissive: 0x1d4ed8,
        emissiveIntensity: 0.35,
        roughness: 0.08,
        metalness: 0.1,
        transmission: 0.65,
        thickness: 0.35,
        clearcoat: 1.0,
        clearcoatRoughness: 0.06,
      }),
    ),
  );
  crystal.position.y = 0.08;
  group.add(crystal);

  // Inner luminous sovereign heart
  const innerHeart = new THREE.Mesh(
    trackGeo(t, new THREE.IcosahedronGeometry(0.045, 0)),
    trackMat(
      t,
      new THREE.MeshStandardMaterial({
        color: 0xfde68a,
        emissive: 0xf59e0b,
        emissiveIntensity: 1.8,
        roughness: 0.15,
        metalness: 0.2,
      }),
    ),
  );
  innerHeart.position.y = 0.08;
  group.add(innerHeart);

  // 5 orbiting SCC pillar harmonic nodes
  const pillarNodes = new THREE.Group();
  pillarNodes.position.y = 0.08;
  const pillarColors = [0xf472b6, 0x38bdf8, 0x34d399, 0xfacc15, 0xa78bfa];
  const nodeGeo = trackGeo(t, new THREE.OctahedronGeometry(0.02, 0));
  for (let i = 0; i < 5; i++) {
    const angle = (i / 5) * Math.PI * 2;
    const nodeMat = trackMat(
      t,
      new THREE.MeshStandardMaterial({
        color: pillarColors[i],
        emissive: pillarColors[i],
        emissiveIntensity: 1.1,
        roughness: 0.2,
        metalness: 0.4,
      }),
    );
    const node = new THREE.Mesh(nodeGeo, nodeMat);
    node.position.set(Math.cos(angle) * 0.31, Math.sin(angle * 2) * 0.04, Math.sin(angle) * 0.31);
    pillarNodes.add(node);
  }
  group.add(pillarNodes);

  return { group, ringA, ringB, ringC, crystal, innerHeart, pillarNodes };
}

// ---------------------------------------------------------------------------
// 2. GUARDIAN MONOLITHS (DISTINCT 7-PART COMPOSITE SCULPTURES)
// ---------------------------------------------------------------------------
export interface GuardianMonolithRefs {
  id: GuardianProfile['id'];
  group: THREE.Group;
  emblem: THREE.Group;
  selectRing: THREE.Mesh;
  baseY: number;
  targetScale: number;
}

export function createGuardianMonolith(
  t: DisposableTracker,
  guardian: GuardianProfile,
  brushedTex: THREE.CanvasTexture,
  circuitTex: THREE.CanvasTexture,
  shadowTex: THREE.CanvasTexture,
): GuardianMonolithRefs {
  const group = new THREE.Group();
  group.name = `Guardian_${guardian.id}`;
  group.userData = { guardianId: guardian.id, interactiveType: 'guardian' };

  const primaryColor = new THREE.Color(guardian.colorHex);
  const accentColor = new THREE.Color(guardian.accentHex);

  const stoneMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0x0f172a,
      map: circuitTex,
      roughnessMap: brushedTex,
      roughness: 0.48,
      metalness: 0.55,
    }),
  );

  const metalMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: primaryColor,
      roughnessMap: brushedTex,
      roughness: 0.28,
      metalness: 0.84,
    }),
  );

  const glowMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: accentColor,
      emissive: primaryColor,
      emissiveIntensity: 1.35,
      roughness: 0.18,
      metalness: 0.3,
    }),
  );

  // Contact shadow
  const shadow = new THREE.Mesh(
    trackGeo(t, new THREE.PlaneGeometry(0.38, 0.38)),
    trackMat(t, new THREE.MeshBasicMaterial({ map: shadowTex, transparent: true, depthWrite: false })),
  );
  shadow.rotation.x = -Math.PI / 2;
  shadow.position.y = 0.002;
  group.add(shadow);

  // Stepped pedestal
  const pedLower = new THREE.Mesh(trackGeo(t, new THREE.CylinderGeometry(0.11, 0.135, 0.04, 6)), stoneMat);
  pedLower.position.y = 0.02;
  group.add(pedLower);

  const pedUpper = new THREE.Mesh(trackGeo(t, new THREE.CylinderGeometry(0.085, 0.105, 0.03, 6)), metalMat);
  pedUpper.position.y = 0.055;
  group.add(pedUpper);

  // Tapered obelisk shaft
  const shaft = new THREE.Mesh(trackGeo(t, new THREE.CylinderGeometry(0.045, 0.072, 0.32, 4)), stoneMat);
  shaft.position.y = 0.23;
  shaft.rotation.y = Math.PI / 4;
  group.add(shaft);

  // Twin vertical metallic inlay ribs
  const ribGeo = trackGeo(t, new THREE.BoxGeometry(0.012, 0.26, 0.095));
  const rib1 = new THREE.Mesh(ribGeo, metalMat);
  rib1.position.y = 0.23;
  group.add(rib1);

  // Crown cap
  const cap = new THREE.Mesh(trackGeo(t, new THREE.ConeGeometry(0.052, 0.05, 4)), metalMat);
  cap.position.y = 0.415;
  cap.rotation.y = Math.PI / 4;
  group.add(cap);

  // Distinct floating emblem per Guardian
  const emblem = new THREE.Group();
  emblem.position.y = 0.51;

  if (guardian.id === 'ANUBIS') {
    // Sentinel shield & twin angular ears/pylons
    const shield = new THREE.Mesh(trackGeo(t, new THREE.OctahedronGeometry(0.045, 0)), glowMat);
    shield.scale.set(0.85, 1.25, 0.55);
    emblem.add(shield);
    const earGeo = trackGeo(t, new THREE.ConeGeometry(0.012, 0.075, 4));
    const earL = new THREE.Mesh(earGeo, metalMat);
    earL.position.set(-0.028, 0.052, 0);
    earL.rotation.z = 0.12;
    const earR = new THREE.Mesh(earGeo, metalMat);
    earR.position.set(0.028, 0.052, 0);
    earR.rotation.z = -0.12;
    emblem.add(earL, earR);
  } else if (guardian.id === 'MAAT') {
    // Sovereign scales of justice
    const beam = new THREE.Mesh(trackGeo(t, new THREE.BoxGeometry(0.13, 0.008, 0.008)), metalMat);
    beam.position.y = 0.02;
    const panGeo = trackGeo(t, new THREE.CylinderGeometry(0.024, 0.012, 0.01, 12));
    const panL = new THREE.Mesh(panGeo, glowMat);
    panL.position.set(-0.055, -0.02, 0);
    const panR = new THREE.Mesh(panGeo, glowMat);
    panR.position.set(0.055, -0.02, 0);
    const jewel = new THREE.Mesh(trackGeo(t, new THREE.OctahedronGeometry(0.02, 0)), glowMat);
    jewel.position.y = 0.045;
    emblem.add(beam, panL, panR, jewel);
  } else if (guardian.id === 'THOTH') {
    // Lunar crescent & archival scroll crystal
    const crescent = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.042, 0.008, 12, 32, Math.PI * 1.25)), metalMat);
    crescent.rotation.z = Math.PI * 0.85;
    const disc = new THREE.Mesh(trackGeo(t, new THREE.SphereGeometry(0.028, 16, 16)), glowMat);
    disc.position.y = 0.01;
    emblem.add(crescent, disc);
  } else {
    // THEOA architectural astrolabe rings
    const outerArc = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.05, 0.006, 12, 32)), metalMat);
    const innerArc = new THREE.Mesh(trackGeo(t, new THREE.TorusGeometry(0.032, 0.006, 12, 24)), glowMat);
    innerArc.rotation.x = Math.PI / 2;
    const core = new THREE.Mesh(trackGeo(t, new THREE.BoxGeometry(0.022, 0.022, 0.022)), glowMat);
    core.rotation.set(0.6, 0.6, 0);
    emblem.add(outerArc, innerArc, core);
  }
  group.add(emblem);

  // Interactive selection/hover base ring
  const selectRing = new THREE.Mesh(
    trackGeo(t, new THREE.TorusGeometry(0.145, 0.006, 10, 36)),
    trackMat(
      t,
      new THREE.MeshStandardMaterial({
        color: primaryColor,
        emissive: primaryColor,
        emissiveIntensity: 0.7,
        roughness: 0.2,
        metalness: 0.6,
        transparent: true,
        opacity: 0.55,
      }),
    ),
  );
  selectRing.rotation.x = Math.PI / 2;
  selectRing.position.y = 0.015;
  group.add(selectRing);

  return {
    id: guardian.id,
    group,
    emblem,
    selectRing,
    baseY: 0,
    targetScale: 1,
  };
}

// ---------------------------------------------------------------------------
// 3. STRICTLY SEPARATED 70 SEC / 18 AU / 47 CAB INSTANCED ORBITAL RINGS
// ---------------------------------------------------------------------------
export interface InventoryRingsRefs {
  group: THREE.Group;
  secMesh: THREE.InstancedMesh;
  auMesh: THREE.InstancedMesh;
  cabMesh: THREE.InstancedMesh;
}

export function createInventoryRings(t: DisposableTracker): InventoryRingsRefs {
  const group = new THREE.Group();
  group.name = 'SeparatedInventoryRings';

  const dummy = new THREE.Object3D();
  const color = new THREE.Color();

  // Inner Ring: 70 SEC Verification Controls (SEC-064..070 tinted crimson-amber BLOCKED)
  const secGeo = trackGeo(t, new THREE.BoxGeometry(0.014, 0.024, 0.014));
  const secMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xffffff,
      roughness: 0.25,
      metalness: 0.6,
      emissive: 0x0e7490,
      emissiveIntensity: 0.45,
    }),
  );
  const secMesh = new THREE.InstancedMesh(secGeo, secMat, 70);
  for (let i = 0; i < 70; i++) {
    const angle = (i / 70) * Math.PI * 2;
    const radius = 0.44;
    dummy.position.set(Math.cos(angle) * radius, Math.sin(angle * 3) * 0.015, Math.sin(angle) * radius);
    dummy.rotation.set(0, -angle, 0);
    dummy.scale.setScalar(i >= 63 ? 1.25 : 1.0);
    dummy.updateMatrix();
    secMesh.setMatrixAt(i, dummy.matrix);
    // SEC-064..SEC-070 are required governance gates (BLOCKED)
    color.setHex(i >= 63 ? 0xef4444 : 0x38bdf8);
    secMesh.setColorAt(i, color);
  }
  secMesh.instanceMatrix.needsUpdate = true;
  if (secMesh.instanceColor) secMesh.instanceColor.needsUpdate = true;
  secMesh.computeBoundingSphere();
  group.add(secMesh);

  // Middle Ring: 18 Australian Governance Controls (Sovereign Gold)
  const auGeo = trackGeo(t, new THREE.OctahedronGeometry(0.019, 0));
  const auMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xfacc15,
      emissive: 0xb45309,
      emissiveIntensity: 0.75,
      roughness: 0.22,
      metalness: 0.85,
    }),
  );
  const auMesh = new THREE.InstancedMesh(auGeo, auMat, 18);
  for (let i = 0; i < 18; i++) {
    const angle = (i / 18) * Math.PI * 2;
    const radius = 0.56;
    dummy.position.set(Math.cos(angle) * radius, 0.075, Math.sin(angle) * radius);
    dummy.rotation.set(0.3, -angle, 0.3);
    dummy.scale.setScalar(1);
    dummy.updateMatrix();
    auMesh.setMatrixAt(i, dummy.matrix);
  }
  auMesh.instanceMatrix.needsUpdate = true;
  auMesh.computeBoundingSphere();
  group.add(auMesh);

  // Outer Ring: 47 Separate CAB Checklist Items (Missing / NOT_EVIDENCED amber-violet halo)
  const cabGeo = trackGeo(t, new THREE.CylinderGeometry(0.008, 0.008, 0.022, 6));
  const cabMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xf59e0b,
      emissive: 0x92400e,
      emissiveIntensity: 0.6,
      roughness: 0.3,
      metalness: 0.7,
    }),
  );
  const cabMesh = new THREE.InstancedMesh(cabGeo, cabMat, 47);
  for (let i = 0; i < 47; i++) {
    const angle = (i / 47) * Math.PI * 2;
    const radius = 0.68;
    dummy.position.set(Math.cos(angle) * radius, -0.055, Math.sin(angle) * radius);
    dummy.rotation.set(0, 0, Math.PI / 6);
    dummy.scale.setScalar(1);
    dummy.updateMatrix();
    cabMesh.setMatrixAt(i, dummy.matrix);
  }
  cabMesh.instanceMatrix.needsUpdate = true;
  cabMesh.computeBoundingSphere();
  group.add(cabMesh);

  return { group, secMesh, auMesh, cabMesh };
}

// ---------------------------------------------------------------------------
// 4. SENTRY ZERO-TRUST TLS 1.3 REDACTION GATE (8-PART COMPOSITE + PACKETS)
// ---------------------------------------------------------------------------
export interface SentryGateRefs {
  group: THREE.Group;
  membrane: THREE.Mesh;
  membraneMat: THREE.MeshPhysicalMaterial;
  packets: THREE.InstancedMesh;
  packetPhases: Float32Array;
  packetLanes: Float32Array;
  pulseEnergy: number;
}

export function createSentryZeroTrustGate(
  t: DisposableTracker,
  brushedTex: THREE.CanvasTexture,
  shadowTex: THREE.CanvasTexture,
): SentryGateRefs {
  const group = new THREE.Group();
  group.name = 'SentryZeroTrustGate';
  group.userData = { interactiveType: 'sentry_gate' };

  const frameMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0x111a30,
      roughnessMap: brushedTex,
      roughness: 0.35,
      metalness: 0.78,
    }),
  );

  const goldTrimMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xeab308,
      roughness: 0.25,
      metalness: 0.88,
    }),
  );

  const emeraldBeaconMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0x10b981,
      emissive: 0x059669,
      emissiveIntensity: 1.4,
      roughness: 0.2,
      metalness: 0.4,
    }),
  );

  // Contact shadow
  const shadow = new THREE.Mesh(
    trackGeo(t, new THREE.PlaneGeometry(0.65, 0.42)),
    trackMat(t, new THREE.MeshBasicMaterial({ map: shadowTex, transparent: true, depthWrite: false })),
  );
  shadow.rotation.x = -Math.PI / 2;
  shadow.position.y = 0.002;
  group.add(shadow);

  // Base platform
  const base = new THREE.Mesh(trackGeo(t, new THREE.BoxGeometry(0.42, 0.04, 0.2)), frameMat);
  base.position.y = 0.02;
  group.add(base);

  // Twin pillars
  const pillarGeo = trackGeo(t, new THREE.BoxGeometry(0.055, 0.46, 0.075));
  const leftPillar = new THREE.Mesh(pillarGeo, frameMat);
  leftPillar.position.set(-0.155, 0.26, 0);
  const rightPillar = new THREE.Mesh(pillarGeo, frameMat);
  rightPillar.position.set(0.155, 0.26, 0);
  group.add(leftPillar, rightPillar);

  // Top lintel & TLS 1.3 crown bar
  const lintel = new THREE.Mesh(trackGeo(t, new THREE.BoxGeometry(0.4, 0.055, 0.095)), frameMat);
  lintel.position.set(0, 0.505, 0);
  group.add(lintel);

  const tlsCrown = new THREE.Mesh(trackGeo(t, new THREE.BoxGeometry(0.32, 0.014, 0.105)), goldTrimMat);
  tlsCrown.position.set(0, 0.54, 0);
  group.add(tlsCrown);

  // Twin emerald TLS 1.3 beacon strips
  const stripGeo = trackGeo(t, new THREE.BoxGeometry(0.012, 0.36, 0.082));
  const stripL = new THREE.Mesh(stripGeo, emeraldBeaconMat);
  stripL.position.set(-0.125, 0.26, 0);
  const stripR = new THREE.Mesh(stripGeo, emeraldBeaconMat);
  stripR.position.set(0.125, 0.26, 0);
  group.add(stripL, stripR);

  // Translucent TLS 1.3 Inspection Membrane
  const membraneMat = trackMat(
    t,
    new THREE.MeshPhysicalMaterial({
      color: 0x34d399,
      emissive: 0x047857,
      emissiveIntensity: 0.55,
      transparent: true,
      opacity: 0.28,
      roughness: 0.1,
      metalness: 0.1,
      side: THREE.DoubleSide,
    }),
  );
  const membrane = new THREE.Mesh(trackGeo(t, new THREE.PlaneGeometry(0.24, 0.42)), membraneMat);
  membrane.position.set(0, 0.26, 0);
  group.add(membrane);

  // 24 Animated telemetry packet instances crossing through the TLS 1.3 membrane
  const packetCount = 24;
  const packetGeo = trackGeo(t, new THREE.OctahedronGeometry(0.013, 0));
  const packetMat = trackMat(
    t,
    new THREE.MeshStandardMaterial({
      color: 0xffffff,
      emissive: 0x10b981,
      emissiveIntensity: 0.65,
      roughness: 0.2,
      metalness: 0.5,
    }),
  );
  const packets = new THREE.InstancedMesh(packetGeo, packetMat, packetCount);
  const packetPhases = new Float32Array(packetCount);
  const packetLanes = new Float32Array(packetCount);
  for (let i = 0; i < packetCount; i++) {
    packetPhases[i] = i / packetCount;
    packetLanes[i] = ((i % 5) - 2) * 0.042;
  }
  packets.computeBoundingSphere();
  group.add(packets);

  return {
    group,
    membrane,
    membraneMat,
    packets,
    packetPhases,
    packetLanes,
    pulseEnergy: 0,
  };
}

// ---------------------------------------------------------------------------
// 5. PROCEDURAL WEB AUDIO HARMONIC ENGINE (MUTED BY DEFAULT)
// ---------------------------------------------------------------------------
export class HarmonicAudioEngine {
  private ctx: AudioContext | null = null;
  private droneOsc: OscillatorNode | null = null;
  private droneGain: GainNode | null = null;
  private enabled = false;

  public isEnabled(): boolean {
    return this.enabled;
  }

  public toggle(): boolean {
    if (!this.enabled) {
      this.enable();
    } else {
      this.disable();
    }
    return this.enabled;
  }

  private enable(): void {
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!this.ctx) {
        this.ctx = new AudioCtx();
      }
      if (this.ctx.state === 'suspended') {
        void this.ctx.resume();
      }
      if (!this.droneOsc) {
        this.droneOsc = this.ctx.createOscillator();
        this.droneGain = this.ctx.createGain();
        this.droneOsc.type = 'sine';
        this.droneOsc.frequency.value = 108; // 432 Hz / 4 sub-harmonic
        this.droneGain.gain.value = 0.018;
        this.droneOsc.connect(this.droneGain);
        this.droneGain.connect(this.ctx.destination);
        this.droneOsc.start();
      }
      this.enabled = true;
      this.playChime(528, 0.25);
    } catch {
      this.enabled = false;
    }
  }

  private disable(): void {
    this.enabled = false;
    if (this.droneGain && this.ctx) {
      this.droneGain.gain.setTargetAtTime(0.0001, this.ctx.currentTime, 0.08);
    }
    if (this.droneOsc) {
      try {
        this.droneOsc.stop(this.ctx ? this.ctx.currentTime + 0.12 : 0);
      } catch {
        // already stopped
      }
      this.droneOsc.disconnect();
      this.droneOsc = null;
      this.droneGain = null;
    }
  }

  public setDroneFrequency(hz: number): void {
    if (!this.enabled || !this.droneOsc || !this.ctx) return;
    this.droneOsc.frequency.setTargetAtTime(Math.max(55, hz / 4), this.ctx.currentTime, 0.25);
  }

  public playChime(freqHz = 528, durationSec = 0.35): void {
    if (!this.enabled || !this.ctx) return;
    try {
      const now = this.ctx.currentTime;
      const osc = this.ctx.createOscillator();
      const gain = this.ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(freqHz, now);
      gain.gain.setValueAtTime(0.001, now);
      gain.gain.exponentialRampToValueAtTime(0.055, now + 0.025);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);
      osc.connect(gain);
      gain.connect(this.ctx.destination);
      osc.start(now);
      osc.stop(now + durationSec + 0.02);
    } catch {
      // ignore audio error
    }
  }

  public dispose(): void {
    this.disable();
    if (this.ctx) {
      void this.ctx.close();
      this.ctx = null;
    }
  }
}
