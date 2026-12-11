import Hls from "hls.js";
import {
  KeyDeniedError,
  LiveFollower,
  type KeyProvider,
  type LiveKeyProvider,
  type Manifest,
  type PeerPool,
  type TrustBundle,
} from "@teamshare/browser-core";
import { createLoaderClass, masterUrl } from "./loader.js";
import { createLiveLoaderClass, liveMasterUrl } from "./live.js";

export interface PlayerOptions {
  manifest: Manifest;
  pool: PeerPool;
  /** Required for private publications; the CMS decides entitlement. */
  keyProvider?: KeyProvider;
  title?: string;
  autoplay?: boolean;
  parallel?: number;
  onLoaded?: (path: string, bytes: number, ms: number) => void;
}

export interface LivePlayerOptions {
  live: {
    pool: PeerPool;
    /** Pinned creator root plus its signed delegations (role "live") and revocations. */
    trust: TrustBundle;
    stream: string;
    refreshMs?: number;
  };
  /** Required for private streams; the CMS decides entitlement. */
  keyProvider?: LiveKeyProvider;
  title?: string;
  autoplay?: boolean;
  /** Verified segments per rendition required before playback starts (default 3). */
  minSegments?: number;
  onLoaded?: (path: string, bytes: number, ms: number) => void;
}

const fmt = (s: number): string => {
  if (!Number.isFinite(s)) return "0:00";
  const m = Math.floor(s / 60);
  const sec = Math.floor(s % 60);
  return `${m}:${sec.toString().padStart(2, "0")}`;
};

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls: string,
  attrs: Record<string, string> = {},
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  e.className = cls;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

/**
 * Accessible embeddable player. CSS contract: every element carries a stable `ts-player__*`
 * class; state is exposed as `data-state` / `data-error` attributes on the root.
 */
export class TeamSharePlayer {
  readonly root: HTMLDivElement;
  readonly video: HTMLVideoElement;
  hls: Hls | null = null;
  private status: HTMLDivElement;
  private errorBox: HTMLDivElement;
  private playBtn: HTMLButtonElement;
  private seek: HTMLInputElement;
  private time: HTMLSpanElement;
  private muteBtn: HTMLButtonElement;
  private volume: HTMLInputElement;
  private quality: HTMLSelectElement;
  private fsBtn: HTMLButtonElement;
  /** Set for live streams: the verified signed-log follower feeding HLS.js. */
  follower: LiveFollower | null = null;

  private constructor(
    container: HTMLElement,
    private readonly opts: PlayerOptions | LivePlayerOptions,
  ) {
    this.root = el("div", "ts-player", {
      tabindex: "0",
      role: "region",
      "aria-label": opts.title ? `Video player: ${opts.title}` : "Video player",
      "data-state": "loading",
    });
    this.video = el("video", "ts-player__video", { playsinline: "" });
    this.video.controls = false;
    const bar = el("div", "ts-player__controls", {
      role: "group",
      "aria-label": "Playback controls",
    });
    this.playBtn = el("button", "ts-player__play", { type: "button", "aria-label": "Play" });
    this.playBtn.textContent = "Play";
    this.seek = el("input", "ts-player__seek", {
      type: "range",
      min: "0",
      max: "0",
      step: "0.1",
      value: "0",
      "aria-label": "Seek",
    });
    this.time = el("span", "ts-player__time", { "aria-live": "off" });
    this.time.textContent = "0:00 / 0:00";
    this.muteBtn = el("button", "ts-player__mute", { type: "button", "aria-label": "Mute" });
    this.muteBtn.textContent = "Mute";
    this.volume = el("input", "ts-player__volume", {
      type: "range",
      min: "0",
      max: "1",
      step: "0.05",
      value: "1",
      "aria-label": "Volume",
    });
    this.quality = el("select", "ts-player__quality", { "aria-label": "Quality" });
    this.fsBtn = el("button", "ts-player__fullscreen", {
      type: "button",
      "aria-label": "Full screen",
    });
    this.fsBtn.textContent = "Full screen";
    this.status = el("div", "ts-player__status", { role: "status", "aria-live": "polite" });
    this.errorBox = el("div", "ts-player__error", { role: "alert", hidden: "" });
    bar.append(
      this.playBtn,
      this.seek,
      this.time,
      this.muteBtn,
      this.volume,
      this.quality,
      this.fsBtn,
    );
    this.root.append(this.video, bar, this.status, this.errorBox);
    container.append(this.root);
    this.wire();
  }

  static async create(container: HTMLElement, opts: PlayerOptions): Promise<TeamSharePlayer> {
    const p = new TeamSharePlayer(container, opts);
    await p.start();
    return p;
  }

  /** Live stream player: playlists are synthesised from the verified signed live log. */
  static async createLive(
    container: HTMLElement,
    opts: LivePlayerOptions,
  ): Promise<TeamSharePlayer> {
    const p = new TeamSharePlayer(container, opts);
    p.root.setAttribute("data-live", "true");
    await p.startLive(opts);
    return p;
  }

  /**
   * Distance between now and the program date time being played (signed segment pdt), in ms.
   * An estimate of glass-to-glass latency; it relies on the publisher and viewer clocks.
   */
  liveLatencyMs(): number | null {
    const d = this.hls?.playingDate;
    return d ? Date.now() - d.getTime() : null;
  }

  private async startLive(o: LivePlayerOptions): Promise<void> {
    if (!Hls.isSupported()) {
      this.showError(
        "This browser lacks Media Source Extensions; TeamShare cannot verify native HLS playback.",
      );
      return;
    }
    const follower = new LiveFollower({
      pool: o.live.pool,
      trust: o.live.trust,
      stream: o.live.stream,
      ...(o.live.refreshMs ? { refreshMs: o.live.refreshMs } : {}),
      onUpdate: () => this.applyLivePolicy(),
    });
    this.follower = follower;
    try {
      this.setStatus("Connecting to live stream…");
      await follower.start();
      const enc = follower.log.start?.encryption;
      if (enc) {
        if (!o.keyProvider) {
          this.showError("This stream is private and no key service is configured.");
          return;
        }
        this.setStatus("Checking access…");
        follower.key = await o.keyProvider(o.live.stream, enc.keyEpoch);
      }
      this.setStatus("Waiting for live video…");
      await follower.ready(o.minSegments ?? 3);
    } catch (e) {
      follower.stop();
      this.showError(
        e instanceof KeyDeniedError
          ? "You do not have access to this stream."
          : `Could not start live stream: ${(e as Error).message}`,
      );
      return;
    }
    const Loader = createLiveLoaderClass({
      follower,
      ...(o.onLoaded ? { onLoaded: o.onLoaded } : {}),
    });
    const hls = new Hls({ loader: Loader as never, enableWorker: true, lowLatencyMode: false });
    this.hls = hls;
    this.attach(hls, o.autoplay);
    hls.loadSource(liveMasterUrl(o.live.stream));
  }

  /** Caps adaptive quality to the renditions the newest signed policy still offers. */
  private applyLivePolicy(): void {
    const hls = this.hls;
    const log = this.follower?.log;
    if (!hls || !log) return;
    if (log.end) this.setStatus("Stream ended");
    const allowed = new Set(log.allowed);
    let cap = -1;
    hls.levels.forEach((l, i) => {
      const name = /media-([^/]+)\.m3u8$/.exec(l.uri)?.[1];
      if (name && allowed.has(name)) cap = Math.max(cap, i);
    });
    const next = cap === hls.levels.length - 1 ? -1 : cap;
    if (hls.autoLevelCapping !== next) hls.autoLevelCapping = next;
  }

  private setStatus(text: string): void {
    this.status.textContent = text;
  }

  showError(message: string): void {
    this.root.setAttribute("data-state", "error");
    this.root.setAttribute("data-error", message);
    this.errorBox.hidden = false;
    this.errorBox.textContent = message;
  }

  private async start(): Promise<void> {
    const o = this.opts;
    if (!("manifest" in o)) return;
    const m = o.manifest;
    if (!Hls.isSupported()) {
      // Native HLS cannot use a custom loader, so bytes could not be verified. Refuse honestly.
      this.showError(
        "This browser lacks Media Source Extensions; TeamShare cannot verify native HLS playback.",
      );
      return;
    }
    let key: Uint8Array | undefined;
    if (m.encryption) {
      if (!o.keyProvider) {
        this.showError("This video is private and no key service is configured.");
        return;
      }
      try {
        this.setStatus("Checking access…");
        key = await o.keyProvider(m);
      } catch (e) {
        this.showError(
          e instanceof KeyDeniedError
            ? "You do not have access to this video."
            : `Could not obtain access: ${(e as Error).message}`,
        );
        return;
      }
    }
    const Loader = createLoaderClass({
      manifest: m,
      pool: o.pool,
      ...(key ? { key } : {}),
      ...(o.parallel ? { parallel: o.parallel } : {}),
      ...(o.onLoaded ? { onLoaded: o.onLoaded } : {}),
    });
    const hls = new Hls({ loader: Loader as never, enableWorker: true, lowLatencyMode: false });
    this.hls = hls;
    this.attach(hls, o.autoplay);
    hls.loadSource(masterUrl(m));
  }

  private attach(hls: Hls, autoplay: boolean | undefined): void {
    hls.on(Hls.Events.MANIFEST_PARSED, (_e, data) => {
      this.quality.replaceChildren(new Option("Auto", "-1"));
      data.levels.forEach((l, i) =>
        this.quality.append(new Option(l.height ? `${l.height}p` : `Level ${i + 1}`, String(i))),
      );
      this.root.setAttribute("data-state", "ready");
      this.setStatus("Ready");
      if (autoplay) void this.video.play().catch(() => undefined);
    });
    hls.on(Hls.Events.LEVEL_SWITCHED, (_e, data) => {
      this.root.setAttribute("data-level", String(data.level));
    });
    hls.on(Hls.Events.ERROR, (_e, data) => {
      if (data.fatal) {
        const why = data.error?.message ?? data.reason ?? "";
        this.showError(`Playback failed: ${data.details}${why ? ` (${why})` : ""}`);
      }
    });
    hls.attachMedia(this.video);
  }

  private wire(): void {
    const v = this.video;
    const sync = (): void => {
      this.seek.max = String(Number.isFinite(v.duration) ? v.duration : 0);
      this.seek.value = String(v.currentTime);
      this.seek.setAttribute("aria-valuetext", `${fmt(v.currentTime)} of ${fmt(v.duration)}`);
      this.time.textContent = `${fmt(v.currentTime)} / ${fmt(v.duration)}`;
    };
    v.addEventListener("timeupdate", sync);
    v.addEventListener("durationchange", sync);
    v.addEventListener("play", () => {
      this.playBtn.textContent = "Pause";
      this.playBtn.setAttribute("aria-label", "Pause");
      this.root.setAttribute("data-state", "playing");
    });
    v.addEventListener("pause", () => {
      this.playBtn.textContent = "Play";
      this.playBtn.setAttribute("aria-label", "Play");
      if (this.root.getAttribute("data-state") !== "error")
        this.root.setAttribute("data-state", "paused");
    });
    v.addEventListener("waiting", () => this.setStatus("Buffering…"));
    v.addEventListener("ended", () => this.root.setAttribute("data-state", "ended"));
    v.addEventListener("playing", () => this.setStatus("Playing"));
    v.addEventListener("volumechange", () => {
      this.muteBtn.textContent = v.muted ? "Unmute" : "Mute";
      this.muteBtn.setAttribute("aria-label", v.muted ? "Unmute" : "Mute");
      this.volume.value = String(v.volume);
    });
    this.playBtn.addEventListener("click", () => this.toggle());
    this.seek.addEventListener("input", () => this.seekTo(Number(this.seek.value)));
    this.muteBtn.addEventListener("click", () => (v.muted = !v.muted));
    this.volume.addEventListener("input", () => (v.volume = Number(this.volume.value)));
    this.quality.addEventListener("change", () => this.setLevel(Number(this.quality.value)));
    this.fsBtn.addEventListener("click", () => void this.toggleFullscreen());
    this.root.addEventListener("keydown", (e) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) return;
      const handled = this.onKey(e.key);
      if (handled) e.preventDefault();
    });
  }

  /** Keyboard contract: Space/K play-pause, arrows seek/volume, M mute, F full screen, Home/End. */
  onKey(key: string): boolean {
    const v = this.video;
    switch (key) {
      case " ":
      case "k":
        this.toggle();
        return true;
      case "ArrowLeft":
        this.seekTo(v.currentTime - 5);
        return true;
      case "ArrowRight":
        this.seekTo(v.currentTime + 5);
        return true;
      case "ArrowUp":
        v.volume = Math.min(1, v.volume + 0.1);
        return true;
      case "ArrowDown":
        v.volume = Math.max(0, v.volume - 0.1);
        return true;
      case "m":
        v.muted = !v.muted;
        return true;
      case "f":
        void this.toggleFullscreen();
        return true;
      case "Home":
        this.seekTo(0);
        return true;
      case "End":
        this.seekTo(v.duration);
        return true;
      default:
        return false;
    }
  }

  toggle(): void {
    if (this.video.paused) void this.video.play().catch(() => undefined);
    else this.video.pause();
  }

  seekTo(t: number): void {
    const d = Number.isFinite(this.video.duration) ? this.video.duration : 0;
    this.video.currentTime = Math.max(0, Math.min(d, t));
  }

  /** -1 selects automatic (adaptive) quality. */
  setLevel(level: number): void {
    if (this.hls) this.hls.currentLevel = level;
  }

  async toggleFullscreen(): Promise<void> {
    if (document.fullscreenElement) await document.exitFullscreen().catch(() => undefined);
    else await this.root.requestFullscreen?.().catch(() => undefined);
  }

  destroy(): void {
    this.follower?.stop();
    this.hls?.destroy();
    this.hls = null;
    this.root.remove();
  }
}
