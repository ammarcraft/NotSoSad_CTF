// Lightweight Web Audio API + local MP3 ambient engine with smooth fade-in/out.
// Safely wrapped in try/catch so restricted browser environments never break UI.

let sharedCtx: AudioContext | null = null;
let ambientMasterGain: GainNode | null = null;
let ambientTimer: number | null = null;
let oceanSource: AudioBufferSourceNode | null = null;
let htmlAudioEl: HTMLAudioElement | null = null;
let fadeTimer: number | null = null;
let isPlaying = false;

function clearFadeTimer(): void {
  if (fadeTimer !== null) {
    window.clearInterval(fadeTimer);
    fadeTimer = null;
  }
}

function getCtx(): AudioContext | null {
  try {
    if (typeof window === 'undefined') return null;
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) return null;
    if (!sharedCtx) {
      sharedCtx = new AudioCtx();
    }
    if (sharedCtx.state === 'suspended') {
      void sharedCtx.resume();
    }
    return sharedCtx;
  } catch {
    return null;
  }
}

export function playScrollSfx(direction: 'open' | 'close', muted: boolean): void {
  if (muted) return;
  try {
    const ctx = getCtx();
    if (!ctx) return;
    const now = ctx.currentTime;
    const duration = direction === 'open' ? 0.55 : 0.42;

    // 1. Parchment rustle (bandpass-filtered noise)
    const bufferSize = Math.floor(ctx.sampleRate * duration);
    const buffer = ctx.createBuffer(1, bufferSize, ctx.sampleRate);
    const data = buffer.getChannelData(0);
    for (let i = 0; i < bufferSize; i++) {
      data[i] = (Math.random() * 2 - 1) * 0.6;
    }
    const noise = ctx.createBufferSource();
    noise.buffer = buffer;

    const filter = ctx.createBiquadFilter();
    filter.type = 'bandpass';
    filter.Q.value = 1.6;
    if (direction === 'open') {
      filter.frequency.setValueAtTime(750, now);
      filter.frequency.exponentialRampToValueAtTime(2200, now + duration);
    } else {
      filter.frequency.setValueAtTime(2100, now);
      filter.frequency.exponentialRampToValueAtTime(680, now + duration);
    }

    const noiseGain = ctx.createGain();
    noiseGain.gain.setValueAtTime(0.001, now);
    noiseGain.gain.linearRampToValueAtTime(0.075, now + 0.06);
    noiseGain.gain.exponentialRampToValueAtTime(0.001, now + duration);

    noise.connect(filter);
    filter.connect(noiseGain);
    noiseGain.connect(ctx.destination);
    noise.start(now);
    noise.stop(now + duration);

    // 2. Soft wooden roller tap
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    const tapStart = direction === 'open' ? now : now + duration - 0.12;
    osc.frequency.setValueAtTime(direction === 'open' ? 140 : 120, tapStart);
    osc.frequency.exponentialRampToValueAtTime(68, tapStart + 0.11);

    const oscGain = ctx.createGain();
    oscGain.gain.setValueAtTime(0.001, tapStart);
    oscGain.gain.linearRampToValueAtTime(0.09, tapStart + 0.015);
    oscGain.gain.exponentialRampToValueAtTime(0.001, tapStart + 0.12);

    osc.connect(oscGain);
    oscGain.connect(ctx.destination);
    osc.start(tapStart);
    osc.stop(tapStart + 0.13);
  } catch {
    // Never let audio failures disrupt UI
  }
}

function startSynthFallback(): boolean {
  try {
    const ctx = getCtx();
    if (!ctx) return false;
    if (isPlaying) return true;

    const master = ctx.createGain();
    master.gain.setValueAtTime(0.001, ctx.currentTime);
    master.gain.linearRampToValueAtTime(0.14, ctx.currentTime + 1.2);
    master.connect(ctx.destination);
    ambientMasterGain = master;

    // Gentle ocean surf bed
    const len = ctx.sampleRate * 4;
    const surfBuf = ctx.createBuffer(1, len, ctx.sampleRate);
    const ch = surfBuf.getChannelData(0);
    let last = 0;
    for (let i = 0; i < len; i++) {
      const white = Math.random() * 2 - 1;
      ch[i] = (last + 0.03 * white) / 1.03;
      last = ch[i];
      ch[i] *= 1.8;
    }
    const surf = ctx.createBufferSource();
    surf.buffer = surfBuf;
    surf.loop = true;

    const surfFilter = ctx.createBiquadFilter();
    surfFilter.type = 'lowpass';
    surfFilter.frequency.value = 380;

    const lfo = ctx.createOscillator();
    lfo.frequency.value = 0.14;
    const lfoGain = ctx.createGain();
    lfoGain.gain.value = 180;
    lfo.connect(lfoGain);
    lfoGain.connect(surfFilter.frequency);
    lfo.start();

    const surfGain = ctx.createGain();
    surfGain.gain.value = 0.32;
    surf.connect(surfFilter);
    surfFilter.connect(surfGain);
    surfGain.connect(master);
    surf.start();
    oceanSource = surf;

    // Maritime D-Dorian lute-like plucked motif
    const melody = [
      293.66, 349.23, 440.0, 392.0,
      329.63, 293.66, 261.63, 293.66,
      349.23, 392.0, 440.0, 523.25,
      440.0, 392.0, 329.63, 293.66,
    ];
    let step = 0;

    const playNote = () => {
      if (!isPlaying || !sharedCtx || !ambientMasterGain) return;
      const now = sharedCtx.currentTime;
      const freq = melody[step % melody.length];
      step += 1;

      const osc = sharedCtx.createOscillator();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(freq, now);

      const g = sharedCtx.createGain();
      g.gain.setValueAtTime(0.001, now);
      g.gain.linearRampToValueAtTime(0.18, now + 0.04);
      g.gain.exponentialRampToValueAtTime(0.001, now + 1.35);

      osc.connect(g);
      g.connect(ambientMasterGain);
      osc.start(now);
      osc.stop(now + 1.4);

      if ((step - 1) % 4 === 0) {
        const bass = sharedCtx.createOscillator();
        bass.type = 'sine';
        bass.frequency.setValueAtTime(freq / 2, now);
        const bg = sharedCtx.createGain();
        bg.gain.setValueAtTime(0.001, now);
        bg.gain.linearRampToValueAtTime(0.14, now + 0.12);
        bg.gain.exponentialRampToValueAtTime(0.001, now + 2.6);
        bass.connect(bg);
        bg.connect(ambientMasterGain);
        bass.start(now);
        bass.stop(now + 2.65);
      }
    };

    isPlaying = true;
    playNote();
    ambientTimer = window.setInterval(playNote, 900);
    return true;
  } catch {
    return false;
  }
}

export type MusicMode = 'off' | 'mp3' | 'synth';

export async function startAmbientMusic(): Promise<MusicMode> {
  if (isPlaying) return htmlAudioEl ? 'mp3' : 'synth';
  clearFadeTimer();
  const candidates = ['./audio/pirates-theme.mp3', '/audio/pirates-theme.mp3'];
  for (const src of candidates) {
    try {
      const audio = new Audio(src);
      audio.preload = 'auto';
      audio.loop = true;
      audio.volume = 0.01;
      await audio.play();
      htmlAudioEl = audio;
      isPlaying = true;
      const targetVol = 0.16;
      fadeTimer = window.setInterval(() => {
        if (!htmlAudioEl || htmlAudioEl !== audio || !isPlaying) {
          clearFadeTimer();
          return;
        }
        const next = Math.min(targetVol, audio.volume + 0.015);
        audio.volume = next;
        if (next >= targetVol) {
          clearFadeTimer();
        }
      }, 60);

      audio.addEventListener('error', () => {
        if (htmlAudioEl === audio) {
          clearFadeTimer();
          htmlAudioEl = null;
          isPlaying = false;
          startSynthFallback();
        }
      });
      return 'mp3';
    } catch {
      // Try next candidate or fall back to synth
    }
  }
  clearFadeTimer();
  htmlAudioEl = null;
  return startSynthFallback() ? 'synth' : 'off';
}

export function stopAmbientMusic(): void {
  try {
    isPlaying = false;
    clearFadeTimer();
    if (htmlAudioEl) {
      const audio = htmlAudioEl;
      htmlAudioEl = null;
      // Smooth fade-out before pausing
      fadeTimer = window.setInterval(() => {
        const next = Math.max(0, audio.volume - 0.025);
        audio.volume = next;
        if (next <= 0.001) {
          clearFadeTimer();
          audio.pause();
        }
      }, 35);
    }
    if (ambientTimer !== null) {
      window.clearInterval(ambientTimer);
      ambientTimer = null;
    }
    if (oceanSource) {
      try {
        oceanSource.stop();
      } catch {
        // ignore
      }
      oceanSource = null;
    }
    if (ambientMasterGain && sharedCtx) {
      const now = sharedCtx.currentTime;
      ambientMasterGain.gain.cancelScheduledValues(now);
      ambientMasterGain.gain.linearRampToValueAtTime(0.0001, now + 0.25);
      ambientMasterGain = null;
    }
  } catch {
    // ignore
  }
}
