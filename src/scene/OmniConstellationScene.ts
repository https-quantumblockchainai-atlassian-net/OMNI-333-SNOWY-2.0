import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import * as xb from 'xrblocks';
import { GUARDIANS } from '../data/omni333Data.ts';
import type { GuardianId } from '../types.ts';
import {
  HarmonicAudioEngine,
  createBrushedMetalTexture,
  createConstellationCore,
  createContactShadowTexture,
  createGuardianMonolith,
  createInventoryRings,
  createSentryZeroTrustGate,
  createSovereignCircuitTexture,
  createTracker,
  disposeTracker,
  type ConstellationCoreRefs,
  type DisposableTracker,
  type GuardianMonolithRefs,
  type InventoryRingsRefs,
  type SentryGateRefs,
} from './proceduralCraft.ts';

export interface SceneCallbacks {
  onGuardianSelected?: (id: GuardianId) => void;
  onSentryGateTriggered?: () => void;
  onOpenConsoleTab?: (tab: 'sentry' | 'dashboard' | 'governance' | 'scc' | 'ai') => void;
  onDispose?: () => void;
}

export class OmniConstellationScene extends xb.Script {
  private tracker: DisposableTracker = createTracker();
  private coreRefs!: ConstellationCoreRefs;
  private ringsRefs!: InventoryRingsRefs;
  private sentryGateRefs!: SentryGateRefs;
  private monoliths: GuardianMonolithRefs[] = [];
  private starfield!: THREE.Points;
  private envRenderTarget: THREE.WebGLRenderTarget | null = null;
  private sessionErrorHandler: (() => void) | null = null;

  private activeGuardianId: GuardianId = 'ANUBIS';
  private hoveredGuardianId: GuardianId | null = null;
  private harmonicSpeedScale = 1.0;
  private elapsed = 0;

  private readonly dummy = new THREE.Object3D();
  private readonly rawPacketColor = new THREE.Color(0xef4444);
  private readonly scrubbedPacketColor = new THREE.Color(0x10b981);

  // World-space spatial UI cards
  private leftCard!: xb.UICard;
  private rightCard!: xb.UICard;
  private guardianTitleText!: xb.UIText;
  private guardianBlockerText!: xb.UIText;
  private sentryStatusText!: xb.UIText;
  private sentryRedactionText!: xb.UIText;

  public readonly audio = new HarmonicAudioEngine();
  private callbacks: SceneCallbacks;

  constructor(callbacks: SceneCallbacks = {}) {
    super();
    this.callbacks = callbacks;
  }

  init(): void {
    // 1. Atmosphere, Background & Procedural PBR Reflections
    const scene = xb.core.scene;
    scene.background = new THREE.Color(0x050914);
    scene.fog = new THREE.FogExp2(0x050914, 0.062);

    try {
      if (xb.core.renderer instanceof THREE.WebGLRenderer) {
        const pmrem = new THREE.PMREMGenerator(xb.core.renderer);
        const roomEnv = new RoomEnvironment();
        this.envRenderTarget = pmrem.fromScene(roomEnv, 0.04);
        scene.environment = this.envRenderTarget.texture;
        roomEnv.dispose();
        pmrem.dispose();
      }
    } catch {
      // Fallback safely if PMREM unavailable in headless context
    }

    // 2. Warm/Cool 3-Point Sovereign Lighting Rig
    const hemi = new THREE.HemisphereLight(0x93c5fd, 0x0b1024, 1.45);
    this.add(hemi);

    const keyLight = new THREE.DirectionalLight(0xfff1d6, 2.35);
    keyLight.position.set(2.4, 3.8, 2.2);
    this.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.15);
    rimLight.position.set(-2.8, 1.6, -2.5);
    this.add(rimLight);

    const sentryGlow = new THREE.PointLight(0x10b981, 1.8, 3.2);
    sentryGlow.position.set(1.05, xb.user.height - 0.35, -xb.user.objectDistance - 0.3);
    this.add(sentryGlow);

    // 3. Procedural Textures
    const brushedTex = createBrushedMetalTexture(this.tracker);
    const circuitTex = createSovereignCircuitTexture(this.tracker);
    const shadowTex = createContactShadowTexture(this.tracker);

    const centerY = xb.user.height - 0.48;
    const centerZ = -xb.user.objectDistance - 0.45;

    // 4. Deep Cosmos Starfield (pass-through visual, ignored by reticle)
    const starCount = 420;
    const starPositions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 4.5 + Math.random() * 8.0;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      starPositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      starPositions[i * 3 + 1] = r * Math.cos(phi) + 1.0;
      starPositions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    this.tracker.geometries.push(starGeo);
    const starMat = new THREE.PointsMaterial({
      color: 0xcbd5f5,
      size: 0.028,
      transparent: true,
      opacity: 0.65,
      sizeAttenuation: true,
    });
    this.tracker.materials.push(starMat);
    this.starfield = new THREE.Points(starGeo, starMat);
    this.starfield.xb = { pointerEvents: 'none' };
    this.add(this.starfield);

    // 5. Central Sentient Constellation Orrery
    this.coreRefs = createConstellationCore(this.tracker, brushedTex, circuitTex, shadowTex);
    this.coreRefs.group.position.set(0, centerY, centerZ);
    this.add(this.coreRefs.group);

    // 6. Strictly Separated 70 SEC / 18 AU / 47 CAB Orbital Rings
    this.ringsRefs = createInventoryRings(this.tracker);
    this.ringsRefs.group.position.set(0, centerY + 0.08, centerZ);
    this.ringsRefs.group.xb = { pointerEvents: 'none' };
    this.add(this.ringsRefs.group);

    // 7. Four Guardian Monoliths arranged in a welcoming sovereign arc
    const arcOffsets: Array<[number, number, number]> = [
      [-0.78, centerY - 0.34, centerZ + 0.32], // ANUBIS (front-left)
      [-0.36, centerY - 0.34, centerZ - 0.58], // MA'AT (rear-left)
      [0.36, centerY - 0.34, centerZ - 0.58], // THOTH (rear-right)
      [0.72, centerY - 0.34, centerZ + 0.42], // THEOA (front-right-inner)
    ];

    GUARDIANS.forEach((guardian, idx) => {
      const m = createGuardianMonolith(this.tracker, guardian, brushedTex, circuitTex, shadowTex);
      const [x, y, z] = arcOffsets[idx];
      m.group.position.set(x, y, z);
      m.baseY = y;
      m.group.lookAt(0, y, centerZ + 1.4);
      this.monoliths.push(m);
      this.add(m.group);
    });

    // 8. Sentry Zero-Trust TLS 1.3 Redaction Gate on the right flank
    this.sentryGateRefs = createSentryZeroTrustGate(this.tracker, brushedTex, shadowTex);
    this.sentryGateRefs.group.position.set(1.06, centerY - 0.34, centerZ - 0.02);
    this.sentryGateRefs.group.rotation.y = -0.58;
    this.add(this.sentryGateRefs.group);

    // 9. World-Space Spatial UI Cards (XR Blocks UIKit)
    this.buildSpatialCards(centerY, centerZ);
    this.highlightActiveGuardian(this.activeGuardianId);

    // 10. Graceful Simulator fallback if Enter XR fails with NotSupportedError on desktop/iframe browsers
    const sessionManager = xb.core.webXRSessionManager as
      | {
          addEventListener: (type: string, listener: () => void) => void;
          removeEventListener: (type: string, listener: () => void) => void;
        }
      | undefined;
    if (sessionManager) {
      this.sessionErrorHandler = () => {
        if (!xb.core.simulatorRunning && xb.core.options.enableSimulator) {
          void xb.core.startSimulator().catch(() => {
            // Keep interactive 3D viewport active even if simulator startup is deferred
          });
        }
      };
      sessionManager.addEventListener('sessionerror', this.sessionErrorHandler);
    }
  }

  private buildSpatialCards(centerY: number, centerZ: number): void {
    // Left Spatial Card: Governing Disposition & Active Guardian Inspector
    this.leftCard = new xb.UICard({
      size: { width: 0.72, height: 'auto' },
      manipulation: true,
      edge: true,
      style: {
        padding: 20,
        gap: 10,
        flexDirection: 'column',
        backgroundColor: '#091021',
        borderWidth: 1.5,
        borderColor: '#d9a84e',
        borderRadius: 18,
      },
    });
    this.leftCard.position.set(-1.12, centerY + 0.24, centerZ + 0.38);
    this.leftCard.rotation.y = 0.46;

    const leftHeader = new xb.UIText({
      text: 'OMNI-333 · STEP 12/12 · READ-ONLY',
      style: { fontSize: 13, fontWeight: 700, color: '#facc15' },
    });

    const lockLine = new xb.UIText({
      text: 'NO_GO_FOR_PRODUCTION | HUMAN_CAB_ONLY | Model Authority: 0.0',
      style: { fontSize: 11, color: '#f87171' },
    });

    const sepLine = new xb.UIText({
      text: '70 SEC · 18 AU · 47 CAB · 48 Postman · 55 IR · 256 Sentry · 113 Notion',
      style: { fontSize: 10.5, color: '#93c5fd' },
    });

    this.guardianTitleText = new xb.UIText({
      text: GUARDIANS[0].title,
      style: { fontSize: 14, fontWeight: 600, color: '#ffffff' },
    });

    this.guardianBlockerText = new xb.UIText({
      text: `Blocker: ${GUARDIANS[0].currentBlocker}`,
      style: { fontSize: 11, color: '#cbd5e1' },
    });

    const btnRow = new xb.UIPanel({
      style: {
        flexDirection: 'row',
        gap: 10,
        marginTop: 6,
      },
    });

    const cycleBtn = new xb.UIButton({
      label: 'Next Guardian',
      onClick: () => {
        const idx = GUARDIANS.findIndex((g) => g.id === this.activeGuardianId);
        const next = GUARDIANS[(idx + 1) % GUARDIANS.length];
        this.selectGuardian(next.id);
      },
    });

    const specBtn = new xb.UIButton({
      label: 'Dashboard Spec',
      onClick: () => {
        this.callbacks.onOpenConsoleTab?.('dashboard');
      },
    });

    btnRow.add(cycleBtn, specBtn);
    this.leftCard.add(leftHeader, lockLine, sepLine, this.guardianTitleText, this.guardianBlockerText, btnRow);
    this.add(this.leftCard);

    // Right Spatial Card: Sentry Zero-Trust TLS 1.3 Live Scrubber
    this.rightCard = new xb.UICard({
      size: { width: 0.72, height: 'auto' },
      manipulation: true,
      edge: true,
      style: {
        padding: 20,
        gap: 10,
        flexDirection: 'column',
        backgroundColor: '#091021',
        borderWidth: 1.5,
        borderColor: '#10b981',
        borderRadius: 18,
      },
    });
    this.rightCard.position.set(1.16, centerY + 0.28, centerZ + 0.34);
    this.rightCard.rotation.y = -0.48;

    const rightHeader = new xb.UIText({
      text: 'SENTRY ZERO-TRUST · HTTPS TLS 1.3',
      style: { fontSize: 13, fontWeight: 700, color: '#34d399' },
    });

    this.sentryStatusText = new xb.UIText({
      text: '256 Endpoints Guarded · Operational HTTP Blocked',
      style: { fontSize: 11, color: '#a7f3d0' },
    });

    this.sentryRedactionText = new xb.UIText({
      text: 'Scrubs SHA-256 digests, private.* schemas, CAB RPCs, SQL & JWTs.',
      style: { fontSize: 11, color: '#cbd5e1' },
    });

    const rightBtnRow = new xb.UIPanel({
      style: {
        flexDirection: 'row',
        gap: 10,
        marginTop: 6,
      },
    });

    const scrubBtn = new xb.UIButton({
      label: 'Run Scrub Probe',
      onClick: () => {
        this.pulseSentryGate();
        this.callbacks.onSentryGateTriggered?.();
      },
    });

    const openSentryBtn = new xb.UIButton({
      label: 'Sentry Console',
      onClick: () => {
        this.callbacks.onOpenConsoleTab?.('sentry');
      },
    });

    rightBtnRow.add(scrubBtn, openSentryBtn);
    this.rightCard.add(rightHeader, this.sentryStatusText, this.sentryRedactionText, rightBtnRow);
    this.add(this.rightCard);
  }

  private findInteractiveRoot(object: THREE.Object3D | null | undefined): THREE.Object3D | null {
    let curr: THREE.Object3D | null = object ?? null;
    while (curr) {
      if (curr.userData && curr.userData.interactiveType) return curr;
      curr = curr.parent;
    }
    return null;
  }

  onObjectHoverStart(event: xb.SelectEvent): void {
    const root = this.findInteractiveRoot(event.target);
    if (!root) return;
    if (root.userData.interactiveType === 'guardian') {
      this.hoveredGuardianId = root.userData.guardianId as GuardianId;
    }
  }

  onObjectHoverEnd(): void {
    this.hoveredGuardianId = null;
  }

  onObjectSelectStart(event: xb.SelectEvent): void {
    const root = this.findInteractiveRoot(event.target);
    if (!root) return;
    event.stopGlobalPropagation();

    if (root.userData.interactiveType === 'guardian') {
      const id = root.userData.guardianId as GuardianId;
      this.selectGuardian(id);
    } else if (root.userData.interactiveType === 'sentry_gate') {
      this.pulseSentryGate();
      this.callbacks.onSentryGateTriggered?.();
    }
  }

  public selectGuardian(id: GuardianId): void {
    this.activeGuardianId = id;
    this.highlightActiveGuardian(id);
    const freqMap: Record<GuardianId, number> = {
      ANUBIS: 432,
      MAAT: 528,
      THOTH: 639,
      THEOA: 741,
    };
    this.audio.playChime(freqMap[id], 0.38);
    this.callbacks.onGuardianSelected?.(id);
  }

  private highlightActiveGuardian(id: GuardianId): void {
    const profile = GUARDIANS.find((g) => g.id === id) || GUARDIANS[0];
    if (this.guardianTitleText) {
      this.guardianTitleText.text = profile.title;
    }
    if (this.guardianBlockerText) {
      this.guardianBlockerText.text = `Blocker: ${profile.currentBlocker}`;
    }
  }

  public updateSentrySpatialStatus(redactionCount: number, transportValid: boolean): void {
    this.pulseSentryGate();
    if (this.sentryStatusText) {
      this.sentryStatusText.text = transportValid
        ? `TLS 1.3 Verified · ${redactionCount} Sensitive Fields Scrubbed`
        : 'EGRESS BLOCKED · Non-HTTPS or Unapproved Origin Rejected';
    }
    if (this.sentryRedactionText) {
      this.sentryRedactionText.text = 'Zero SHA-256 digests, private schemas, or JWT tokens leaked.';
    }
  }

  public pulseSentryGate(): void {
    if (this.sentryGateRefs) {
      this.sentryGateRefs.pulseEnergy = 1.0;
    }
    this.audio.playChime(852, 0.3);
  }

  public setHarmonicParameters(speedScale: number, droneHz: number): void {
    this.harmonicSpeedScale = Math.max(0.2, Math.min(2.6, speedScale));
    this.audio.setDroneFrequency(droneHz);
  }

  update(): void {
    const dt = Math.min(xb.getDeltaTime(), 0.05);
    this.elapsed += dt * this.harmonicSpeedScale;

    // 1. Animate Constellation Core Orrery
    if (this.coreRefs) {
      this.coreRefs.ringA.rotation.x += dt * 0.42 * this.harmonicSpeedScale;
      this.coreRefs.ringA.rotation.y += dt * 0.28 * this.harmonicSpeedScale;
      this.coreRefs.ringB.rotation.y -= dt * 0.52 * this.harmonicSpeedScale;
      this.coreRefs.ringB.rotation.z += dt * 0.22 * this.harmonicSpeedScale;
      this.coreRefs.ringC.rotation.x -= dt * 0.34 * this.harmonicSpeedScale;
      this.coreRefs.ringC.rotation.z -= dt * 0.45 * this.harmonicSpeedScale;

      this.coreRefs.crystal.rotation.y += dt * 0.38 * this.harmonicSpeedScale;
      this.coreRefs.crystal.position.y = 0.08 + Math.sin(this.elapsed * 1.6) * 0.015;
      this.coreRefs.innerHeart.rotation.y -= dt * 0.9 * this.harmonicSpeedScale;
      this.coreRefs.innerHeart.position.y = this.coreRefs.crystal.position.y;
      this.coreRefs.pillarNodes.rotation.y += dt * 0.25 * this.harmonicSpeedScale;
    }

    // 2. Counter-rotate the three strictly separate inventory rings
    if (this.ringsRefs) {
      this.ringsRefs.secMesh.rotation.y += dt * 0.09 * this.harmonicSpeedScale;
      this.ringsRefs.auMesh.rotation.y -= dt * 0.14 * this.harmonicSpeedScale;
      this.ringsRefs.cabMesh.rotation.y += dt * 0.06 * this.harmonicSpeedScale;
    }

    // 3. Guardian Monolith micro-interactions & floating emblems
    const damp = 1 - Math.exp(-8 * dt);
    for (let i = 0; i < this.monoliths.length; i++) {
      const m = this.monoliths[i];
      const isSelected = m.id === this.activeGuardianId;
      const isHovered = m.id === this.hoveredGuardianId;
      const targetScale = isSelected ? 1.09 : isHovered ? 1.04 : 1.0;
      const nextScale = THREE.MathUtils.lerp(m.group.scale.x, targetScale, damp);
      m.group.scale.setScalar(nextScale);

      m.emblem.rotation.y += dt * (isSelected ? 1.4 : 0.65);
      m.emblem.position.y = 0.51 + Math.sin(this.elapsed * 2.1 + i * 1.3) * 0.016;
      const ringMat = m.selectRing.material as THREE.MeshStandardMaterial;
      ringMat.opacity = THREE.MathUtils.lerp(ringMat.opacity, isSelected ? 0.95 : isHovered ? 0.72 : 0.32, damp);
      ringMat.emissiveIntensity = isSelected ? 1.6 : 0.55;
    }

    // 4. Sentry Zero-Trust TLS 1.3 Telemetry Packet Stream & Redaction Membrane
    if (this.sentryGateRefs) {
      const g = this.sentryGateRefs;
      g.pulseEnergy = Math.max(0, g.pulseEnergy - dt * 1.25);
      g.membraneMat.emissiveIntensity = 0.55 + g.pulseEnergy * 2.1;
      g.membraneMat.opacity = 0.26 + g.pulseEnergy * 0.32;

      const count = g.packetPhases.length;
      for (let i = 0; i < count; i++) {
        g.packetPhases[i] = (g.packetPhases[i] + dt * (0.28 + g.pulseEnergy * 0.45)) % 1;
        const phase = g.packetPhases[i];
        const zTravel = (phase - 0.5) * 0.68; // negative = entering raw, positive = exiting scrubbed
        const laneX = g.packetLanes[i];
        const yPos = 0.14 + ((i * 7) % 10) * 0.025 + Math.sin(this.elapsed * 3 + i) * 0.008;

        this.dummy.position.set(laneX, yPos, zTravel);
        this.dummy.rotation.set(this.elapsed * 2 + i, this.elapsed * 1.4, 0);
        const scale = phase > 0.45 && phase < 0.55 ? 1.35 : 0.9;
        this.dummy.scale.setScalar(scale);
        this.dummy.updateMatrix();
        g.packets.setMatrixAt(i, this.dummy.matrix);
        g.packets.setColorAt(i, zTravel < 0 ? this.rawPacketColor : this.scrubbedPacketColor);
      }
      g.packets.instanceMatrix.needsUpdate = true;
      if (g.packets.instanceColor) g.packets.instanceColor.needsUpdate = true;
    }

    // 5. Gentle starfield drift
    if (this.starfield) {
      this.starfield.rotation.y += dt * 0.012;
    }
  }

  dispose(): void {
    const sessionManager = xb.core.webXRSessionManager as
      | { removeEventListener: (type: string, listener: () => void) => void }
      | undefined;
    if (sessionManager && this.sessionErrorHandler) {
      sessionManager.removeEventListener('sessionerror', this.sessionErrorHandler);
      this.sessionErrorHandler = null;
    }
    this.audio.dispose();
    if (this.envRenderTarget) {
      if (xb.core.scene && xb.core.scene.environment === this.envRenderTarget.texture) {
        xb.core.scene.environment = null;
      }
      this.envRenderTarget.dispose();
      this.envRenderTarget = null;
    }
    disposeTracker(this.tracker);
    this.callbacks.onDispose?.();
  }
}
