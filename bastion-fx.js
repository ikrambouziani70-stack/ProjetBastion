/* Bastion FX — Calm Tech · Apple Physics · Awwwards Micro-interactions + Web Audio API */
(function () {
  "use strict";

  const SOUND_KEY = "bastion_sound";
  const COOLDOWN_MS = 35;

  const BastionAudio = (() => {
    let ctx = null;
    let master = null;
    let enabled = true;
    let lastError = null;
    const lastPlayed = Object.create(null);

    try {
      const saved = localStorage.getItem(SOUND_KEY);
      if (saved === null) {
        localStorage.setItem(SOUND_KEY, "on");
      } else if (saved === "0" || saved === "off" || saved === "false") {
        enabled = false;
      }
    } catch {}

    function ensureContext() {
      if (!enabled) return null;
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      if (!ctx) {
        try {
          ctx = new AC();
          master = ctx.createGain();
          master.gain.value = 0.4;
          master.connect(ctx.destination);
        } catch (err) {
          lastError = String(err);
          console.warn("[BastionAudio]", err);
          return null;
        }
      }
      return ctx;
    }

    function withRunningContext(fn) {
      const c = ensureContext();
      if (!c || !master) return;
      if (c.state === "running") {
        fn(c);
      } else {
        c.resume().then(() => {
          if (enabled && c.state === "running") fn(c);
        }).catch((err) => {
          lastError = String(err);
          console.warn("[BastionAudio]", err);
        });
      }
    }

    function canPlay(name) {
      if (!enabled) return false;
      const now = performance.now();
      const prev = lastPlayed[name] || 0;
      if (now - prev < COOLDOWN_MS) return false;
      lastPlayed[name] = now;
      return true;
    }

    function jitter() {
      return 1 + (Math.random() * 0.05 - 0.025);
    }

    function tone({ type = "sine", from = 640, to = 640, dur = 0.06, gain = 0.65, filterFreq = 4200, filterType = "lowpass", delay = 0 }) {
      withRunningContext((c) => {
        try {
          const now = c.currentTime + delay;
          const osc = c.createOscillator();
          const filt = c.createBiquadFilter();
          const g = c.createGain();

          osc.type = type;
          osc.frequency.setValueAtTime(from * jitter(), now);
          if (to !== from) {
            osc.frequency.exponentialRampToValueAtTime(Math.max(60, to * jitter()), now + dur);
          }

          filt.type = filterType;
          filt.frequency.setValueAtTime(filterFreq, now);

          g.gain.setValueAtTime(0.0001, now);
          g.gain.linearRampToValueAtTime(gain, now + Math.min(0.006, dur * 0.2));
          g.gain.exponentialRampToValueAtTime(0.0001, now + dur);

          osc.connect(g);
          g.connect(filt);
          filt.connect(master);

          osc.start(now);
          osc.stop(now + dur + 0.02);
        } catch (err) {
          lastError = String(err);
          console.warn("[BastionAudio]", err);
        }
      });
    }

    // Unlock in capture phase on first user gesture
    function unlock() {
      const c = ensureContext();
      if (c && c.state === "suspended") {
        c.resume().catch((err) => console.warn("[BastionAudio]", err));
      }
    }
    ["pointerdown", "keydown", "touchstart"].forEach((evt) => {
      document.addEventListener(evt, unlock, { capture: true, passive: true, once: true });
    });

    return {
      isEnabled() { return enabled; },
      setEnabled(val, confirmSound = false) {
        enabled = Boolean(val);
        try { localStorage.setItem(SOUND_KEY, enabled ? "on" : "off"); } catch {}
        if (enabled && confirmSound) {
          this.success();
        }
        return enabled;
      },
      toggle() {
        return this.setEnabled(!enabled, true);
      },
      click() {
        if (!canPlay("click")) return;
        tone({ type: "triangle", from: 920, to: 320, dur: 0.055, gain: 0.72, filterFreq: 4200 });
      },
      tab() {
        if (!canPlay("tab")) return;
        tone({ type: "sine", from: 1150, to: 580, dur: 0.045, gain: 0.58, filterFreq: 4800 });
      },
      pop() {
        if (!canPlay("pop")) return;
        tone({ type: "sine", from: 640, to: 1080, dur: 0.095, gain: 0.64, filterFreq: 5000 });
      },
      success() {
        if (!canPlay("success")) return;
        tone({ type: "sine", from: 523.25, to: 523.25, dur: 0.22, gain: 0.55, filterFreq: 4600, delay: 0 });
        tone({ type: "triangle", from: 783.99, to: 783.99, dur: 0.32, gain: 0.58, filterFreq: 5200, delay: 0.08 });
      },
      blocked() {
        if (!canPlay("blocked")) return;
        tone({ type: "triangle", from: 340, to: 180, dur: 0.16, gain: 0.78, filterFreq: 3600, delay: 0 });
        tone({ type: "sine", from: 1200, to: 720, dur: 0.045, gain: 0.38, filterFreq: 4800, delay: 0.01 });
      },
      error() {
        if (!canPlay("error")) return;
        tone({ type: "triangle", from: 320, to: 220, dur: 0.11, gain: 0.68, filterFreq: 3600, delay: 0 });
        tone({ type: "triangle", from: 280, to: 195, dur: 0.13, gain: 0.72, filterFreq: 3600, delay: 0.11 });
      },
      killswitch() {
        if (!canPlay("killswitch")) return;
        tone({ type: "sawtooth", from: 420, to: 115, dur: 0.38, gain: 0.72, filterFreq: 3600, delay: 0 });
      },
      test() {
        this.success();
        return { enabled, state: ctx ? ctx.state : "uninitialized", masterGain: master ? master.gain.value : null };
      },
      debug() {
        const info = {
          state: ctx ? ctx.state : "uninitialized",
          soundEnabled: enabled,
          masterGain: master ? master.gain.value : null,
          buttonMounted: Boolean(document.getElementById("bfx-sound-toggle")),
          lastPlayed: Object.assign({}, lastPlayed),
          lastError,
        };
        console.info("[BastionAudio][DEBUG]", info);
        return info;
      },
    };
  })();

  window.BastionAudio = BastionAudio;

  function injectStyles() {
    if (document.getElementById("bastion-fx-styles")) return;
    const style = document.createElement("style");
    style.id = "bastion-fx-styles";
    style.textContent = `
      :root {
        --ease-apple: cubic-bezier(0.22, 1, 0.36, 1);
        --ease-expo: cubic-bezier(0.16, 1, 0.3, 1);
        --ease-detent: cubic-bezier(0.32, 1.25, 0.48, 1);
        --ease-press: cubic-bezier(0.2, 0, 0, 1);
        --dur-press: 95ms;
        --dur-fast: 180ms;
        --dur-base: 320ms;
        --dur-editorial: 640ms;
      }
      .bfx-scroll-bar {
        position: fixed;
        top: 0;
        left: 0;
        right: 0;
        height: 2px;
        background: linear-gradient(90deg, #38bdf8, #34d399);
        transform-origin: 0 50%;
        transform: scaleX(0);
        z-index: 9999;
        pointer-events: none;
        will-change: transform;
      }
      .bfx-sound-btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 32px;
        height: 32px;
        border-radius: 999px;
        border: 1px solid rgba(255,255,255,0.12);
        background: rgba(255,255,255,0.04);
        color: inherit;
        cursor: pointer;
        transition: transform var(--dur-fast) var(--ease-apple), border-color var(--dur-fast) var(--ease-apple), opacity var(--dur-fast) var(--ease-apple);
      }
      .bfx-sound-btn:hover { border-color: rgba(56,189,248,0.55); transform: translateY(-1px); }
      .bfx-sound-btn:active { transform: scale(0.94); transition-duration: var(--dur-press); }
      .bfx-sound-btn[data-muted="1"] { opacity: 0.52; }
      .bfx-ripple-host { position: relative; overflow: hidden; }
      .bfx-ripple {
        position: absolute;
        width: 140px;
        height: 140px;
        margin-left: -70px;
        margin-top: -70px;
        border-radius: 999px;
        background: radial-gradient(circle, rgba(255,255,255,0.22) 0%, rgba(255,255,255,0) 70%);
        transform: scale(0);
        opacity: 0.6;
        pointer-events: none;
        animation: bfxRipple 480ms var(--ease-apple) forwards;
      }
      @keyframes bfxRipple {
        to { transform: scale(2.2); opacity: 0; }
      }
      .bfx-tab-pill {
        position: absolute;
        bottom: 0;
        left: 0;
        height: 2px;
        width: 100px;
        background: linear-gradient(90deg, #38bdf8, #34d399);
        transform-origin: 0 50%;
        pointer-events: none;
        transition: transform var(--dur-base) var(--ease-apple);
        border-radius: 2px;
      }
      [role="tablist"] { position: relative; }
      .btn:active, button:active {
        transform: scale(0.97);
        transition-duration: var(--dur-press);
      }
      .bfx-spotlight {
        position: relative;
      }
      .bfx-spotlight::before {
        content: "";
        position: absolute;
        inset: 0;
        border-radius: inherit;
        background: radial-gradient(280px circle at var(--mx, 50%) var(--my, 50%), rgba(56,189,248,0.08), transparent 65%);
        opacity: 0;
        transition: opacity var(--dur-base) var(--ease-apple);
        pointer-events: none;
      }
      .bfx-spotlight:hover::before { opacity: 1; }
    `;
    document.head.appendChild(style);
  }

  function mountSoundButton() {
    const actions = document.querySelector(".header-actions");
    if (!actions || document.getElementById("bfx-sound-toggle")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "bfx-sound-toggle";
    btn.className = "bfx-sound-btn";
    btn.setAttribute("aria-label", "Activer ou couper les sons d'interface");
    btn.dataset.sfx = "none";

    function renderIcon() {
      const on = BastionAudio.isEnabled();
      btn.dataset.muted = on ? "0" : "1";
      btn.title = on ? "Sons UI activés" : "Sons UI coupés";
      btn.innerHTML = on
        ? '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>'
        : '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>';
    }

    btn.addEventListener("click", () => {
      BastionAudio.toggle();
      renderIcon();
    });
    renderIcon();
    actions.insertBefore(btn, actions.firstChild);
  }

  function mountScrollBar() {
    const bar = document.createElement("div");
    bar.className = "bfx-scroll-bar";
    bar.setAttribute("aria-hidden", "true");
    document.body.appendChild(bar);
    let ticking = false;
    function update() {
      const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      const ratio = Math.min(1, Math.max(0, window.scrollY / max));
      bar.style.transform = `scaleX(${ratio.toFixed(4)})`;
      ticking = false;
    }
    window.addEventListener("scroll", () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    }, { passive: true });
    update();
  }

  function mountMagneticsAndSpotlight() {
    const finePointer = window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    if (!finePointer) return;

    document.querySelectorAll(".btn-primary").forEach((el) => {
      let raf = 0;
      el.addEventListener("mousemove", (e) => {
        const r = el.getBoundingClientRect();
        const dx = Math.max(-5, Math.min(5, ((e.clientX - r.left) / r.width - 0.5) * 10));
        const dy = Math.max(-5, Math.min(5, ((e.clientY - r.top) / r.height - 0.5) * 10));
        if (raf) cancelAnimationFrame(raf);
        raf = requestAnimationFrame(() => {
          el.style.transform = `translate3d(${dx.toFixed(2)}px, ${dy.toFixed(2)}px, 0)`;
        });
      });
      el.addEventListener("mouseleave", () => {
        if (raf) cancelAnimationFrame(raf);
        el.style.transform = "";
      });
    });

    document.querySelectorAll(".bento-card, .hero-card, .card").forEach((card) => {
      card.classList.add("bfx-spotlight");
      card.addEventListener("mousemove", (e) => {
        const r = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${(e.clientX - r.left).toFixed(1)}px`);
        card.style.setProperty("--my", `${(e.clientY - r.top).toFixed(1)}px`);
      }, { passive: true });
    });
  }

  function mountSlidingTabs() {
    document.querySelectorAll('[role="tablist"]').forEach((list) => {
      const pill = document.createElement("span");
      pill.className = "bfx-tab-pill";
      pill.setAttribute("aria-hidden", "true");
      list.appendChild(pill);

      function position() {
        const active = list.querySelector('[aria-selected="true"], .active');
        if (!active) return;
        const lr = list.getBoundingClientRect();
        const ar = active.getBoundingClientRect();
        const x = ar.left - lr.left;
        const sx = Math.max(0.01, ar.width / 100);
        pill.style.transform = `translate3d(${x.toFixed(1)}px, 0, 0) scaleX(${sx.toFixed(3)})`;
      }

      list.addEventListener("click", () => requestAnimationFrame(position));
      window.addEventListener("resize", () => requestAnimationFrame(position), { passive: true });
      requestAnimationFrame(position);
    });
  }

  function mountClickDelegation() {
    document.addEventListener("click", (e) => {
      const target = e.target && e.target.closest ? e.target.closest("[data-sfx], button, a.btn, [role='tab']") : null;
      if (!target) return;

      const sfx = target.dataset.sfx;
      if (sfx === "none") return;
      if (sfx === "killswitch" || target.id === "btn-killswitch") {
        BastionAudio.killswitch();
      } else if (sfx === "pop" || target.id === "btn-guest-login") {
        BastionAudio.pop();
      } else if (sfx === "tab" || target.getAttribute("role") === "tab") {
        BastionAudio.tab();
      } else {
        BastionAudio.click();
      }

      if (target.classList.contains("btn-primary")) {
        target.classList.add("bfx-ripple-host");
        const r = target.getBoundingClientRect();
        const rip = document.createElement("span");
        rip.className = "bfx-ripple";
        rip.style.left = `${e.clientX - r.left}px`;
        rip.style.top = `${e.clientY - r.top}px`;
        target.appendChild(rip);
        rip.addEventListener("animationend", () => rip.remove(), { once: true });
      }
    }, { capture: true, passive: true });
  }

  function init() {
    injectStyles();
    mountSoundButton();
    mountScrollBar();
    mountMagneticsAndSpotlight();
    mountSlidingTabs();
    mountClickDelegation();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
