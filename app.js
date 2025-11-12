/* app.js — standalone demo
   - Put this file next to index.html and styles.css
   - To enable Azure voice: include the SDK <script> in index.html and set
     window.AZURE_SPEECH_KEY and window.AZURE_SPEECH_REGION (dev only).
*/

// defensive DOM ready
(function () {
  // small helper to avoid errors if DOM elements missing
  function $(id) { return document.getElementById(id); }

  const timelineEl = $('timeline');
  const alertsEl = $('alerts');
  const statusEl = $('status');
  const btnRun = $('btn-run');
  const btnReset = $('btn-reset');
  const btnCrack = $('btn-crack');
  const btnSqli = $('btn-sqli');
  const btnXss = $('btn-xss');
  const btnHijack = $('btn-hijack');

  // gracefully abort if crucial DOM not present
  if (!timelineEl || !alertsEl || !statusEl || !btnRun) {
    console.warn('AIS demo: some required DOM nodes are missing. Script will not run.');
    return;
  }

  // state
  let events = [];
  let alerts = [];

  // util
  const now = () => new Date().toLocaleTimeString();
  const randBetween = (a,b) => a + Math.random()*(b-a);

  function pushEvent(type, message, meta) {
    const e = { id: Date.now() + Math.floor(Math.random()*999), type, message, time: now(), meta: meta || {} };
    events.unshift(e); if (events.length > 500) events.pop();
    renderTimeline();
  }

  function pushAlert(obj) {
    alerts.unshift(obj); if (alerts.length > 200) alerts.pop();
    renderAlerts();
  }

  function renderTimeline() {
    timelineEl.innerHTML = '';
    if (events.length === 0) {
      timelineEl.innerHTML = '<li class="meta">No events yet — press Begin Analysis.</li>';
      return;
    }
    for (const e of events) {
      const li = document.createElement('li');
      li.innerHTML = `<div><strong>[${e.time}] ${e.type.toUpperCase()}</strong></div>
                      <div style="margin-top:6px">${escapeHtml(e.message)}</div>
                      ${e.meta && Object.keys(e.meta).length ? `<div class="meta">${escapeHtml(JSON.stringify(e.meta))}</div>` : ''}`;
      timelineEl.appendChild(li);
    }
  }

  function renderAlerts() {
    alertsEl.innerHTML = '';
    if (alerts.length === 0) {
      alertsEl.innerHTML = '<li class="meta">No alerts</li>';
      return;
    }
    for (const a of alerts) {
      const li = document.createElement('li');
      li.className = a.level === 'critical' ? 'alert-critical' : 'alert-high';

      let body = `<div><strong>${escapeHtml(a.message)}</strong></div>`;
      if (a.payload) body += `<div class="meta">payload: ${escapeHtml(String(a.payload))}</div>`;
      if (a.meta) body += `<div class="meta">meta: ${escapeHtml(JSON.stringify(a.meta))}</div>`;

      body += `<div style="margin-top:8px">
                 <button data-id="${a.id}" data-action="explain" class="explain-btn">Explain</button>
                 <button data-id="${a.id}" data-action="copy" class="copy-btn">Copy</button>
               </div>`;

      li.innerHTML = body;
      alertsEl.appendChild(li);
    }

    // attach a single click listener via delegation
    alertsEl.querySelectorAll('button[data-action]').forEach(btn => {
      btn.addEventListener('click', (ev) => {
        const id = ev.currentTarget.dataset.id;
        const action = ev.currentTarget.dataset.action;
        const a = alerts.find(x => String(x.id) === String(id));
        if (!a) return;
        if (action === 'explain') explainAlert(a);
        else if (action === 'copy') {
          navigator.clipboard?.writeText(JSON.stringify(a)).then(() => {
            pushEvent('sys', 'Alert copied to clipboard', { id: a.id });
          }).catch(() => {
            pushEvent('sys', 'Clipboard copy failed', { id: a.id });
          });
        }
      });
    });
  }

  // safe html escape
  function escapeHtml(s) {
    return String(s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }

  // detectors
  function stringEntropy(s = "") {
    if (!s) return 0;
    const freq = {};
    for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
    let e = 0; const L = s.length;
    for (const k in freq) { const p = freq[k] / L; e -= p * Math.log2(p); }
    return Math.min(1, e / 5);
  }

  function detectSQLi(payload = '') {
    if (!payload) return { found:false, reasons:[] };
    const reasons = [];
    const patterns = ["' OR '1'='1'", 'UNION SELECT','--','DROP TABLE','SLEEP(','BENCHMARK('];
    const up = payload.toUpperCase();
    for (const p of patterns) if (up.includes(p.toUpperCase())) reasons.push('pattern:'+p);
    const suspicious = /[\"'();=<>]/.test(payload);
    const ent = stringEntropy(payload);
    if (suspicious) reasons.push('suspicious_chars');
    if (ent > 0.6) reasons.push('high_entropy:'+ent.toFixed(2));
    return { found: reasons.length > 0, reasons };
  }

  function detectXSS(payload = '', domMut = 0) {
    const reasons = [];
    if (payload && /<script|javascript:|onerror=|onload=/.test(payload.toLowerCase())) reasons.push('payload_script');
    if (domMut > 15) reasons.push('dom_mutation:'+domMut);
    return { found: reasons.length > 0, reasons };
  }

  function detectCrackingFromRecent(attempts = []) {
    const reasons = [];
    const count = attempts.length;
    const devices = new Set(attempts.map(a => a.device || 'unknown'));
    if (count >= 6) reasons.push('attempts:'+count);
    if (devices.size >= 4) reasons.push('distinct_devices:'+devices.size);
    return { found: reasons.length > 0, reasons };
  }

  function detectSessionHijack(meta = {}) {
    const reasons = [];
    const { ja3, prevJa3, loc, prevLoc, deviceId, prevDevice } = meta || {};
    if (prevJa3 && ja3 && ja3 !== prevJa3) reasons.push('ja3_change:'+prevJa3+'->'+ja3);
    if (prevDevice && deviceId && deviceId !== prevDevice) reasons.push('device_mismatch:'+prevDevice+'->'+deviceId);
    if (loc && prevLoc && loc !== prevLoc) reasons.push('location_change:'+prevLoc+'->'+loc);
    return { found: reasons.length > 0, reasons };
  }

  // speak wrapper: Azure if SDK loaded & keys present, else browser TTS
  async function speak(text) {
    if (!text) return;
    // check Azure SDK and keys
    const SDK = window.SpeechSDK || window.SpeechSDK; // SDK may be exported to window
    const key = window.AZURE_SPEECH_KEY;
    const region = window.AZURE_SPEECH_REGION;

    if (SDK && key && region) {
      try {
        statusEl.textContent = 'Voiceover: Azure speaking...';
        const speechConfig = SDK.SpeechConfig.fromSubscription(key, region);
        speechConfig.speechSynthesisVoiceName = "en-US-JennyNeural";
        const audioConfig = SDK.AudioConfig.fromDefaultSpeakerOutput();
        const synth = new SDK.SpeechSynthesizer(speechConfig, audioConfig);

        await new Promise((resolve, reject) => {
          synth.speakTextAsync(
            text,
            result => { synth.close(); resolve(); },
            err => { synth.close(); reject(err); }
          );
        });
        statusEl.textContent = 'Voiceover: ready';
        return;
      } catch (err) {
        console.warn('Azure speech failed, falling back to browser TTS', err);
      } finally {
        statusEl.textContent = 'Voiceover: ready';
      }
    }

    // fallback to browser TTS
    browserSpeak(text);
  }

  function browserSpeak(text) {
    try {
      statusEl.textContent = 'Voiceover: speaking...';
      const u = new SpeechSynthesisUtterance(text);
      u.lang = 'en-US';
      u.rate = 0.98;
      u.onend = () => statusEl.textContent = 'Voiceover: ready';
      u.onerror = () => statusEl.textContent = 'Voiceover: unavailable';
      window.speechSynthesis.cancel();
      window.speechSynthesis.speak(u);
    } catch (err) {
      console.error('Browser TTS failed', err);
      statusEl.textContent = 'Voiceover: unavailable';
    }
  }

  // explain helper (humanized)
  function explainAlert(a) {
    const parts = [];
    parts.push("Alright — here's what I saw:");
    if (a.evidence && a.evidence.length) {
      for (const ev of a.evidence) {
        if (ev.startsWith('pattern:')) parts.push(`Matched SQL pattern ${ev.replace('pattern:','')}.`);
        else if (ev.startsWith('high_entropy')) parts.push('Payload looked random (high entropy).');
        else parts.push(ev);
      }
    } else {
      if (a.payload && detectSQLi(a.payload).found) parts.push('Payload shows SQLi markers.');
      if (a.meta && a.meta.domMut > 15) parts.push('Large DOM mutation after load (possible XSS).');
    }
    parts.push('We also saw correlated behavior: typing cadence deviations, rapid API calls, and failed login spikes.');
    parts.push('Recommended: isolate session, require MFA/CAPTCHA, gather forensic traces, escalate to SOC.');
    const text = parts.join(' ');
    pushEvent('analysis', 'Explained alert: ' + a.message, { id: a.id });
    speak(text);
  }

  // injectors
  function injectSQLi() {
    const payload = "id=1' OR '1'='1' --" + Math.random().toString(36).slice(2);
    const det = detectSQLi(payload);
    const id = Date.now();
    pushEvent('input', 'Injected SQLi payload', { payload });
    if (det.found) {
      pushAlert({ id, level: 'critical', message: 'SQL Injection detected — blocked due to anomalous behavior', payload, evidence: det.reasons });
      pushEvent('alert', 'SQLi detected and blocked', { payload });
      speak('SQL injection detected. Behavioral pattern shows automated injection attempt. Blocking connection.');
    }
  }

  function injectXSS() {
    const payload = "<script>alert('xss')</script>";
    const domMut = 40;
    const det = detectXSS(payload, domMut);
    const id = Date.now();
    pushEvent('input', 'Injected XSS payload', { payload, domMut });
    if (det.found) {
      pushAlert({ id, level: 'high', message: 'XSS / DOM injection detected — quarantined after abnormal user behavior', payload, evidence: det.reasons });
      pushEvent('alert', 'XSS detected — quarantining session', { payload });
      speak('Cross-site scripting detected. Behavioral shift in DOM interaction indicates injection. Quarantining session.');
    }
  }

  function injectCracking() {
    const attempts = [];
    for (let i = 0; i < 8; i++) {
      const device = 'spoof-' + Math.floor(Math.random() * 6);
      attempts.push({ t: Date.now(), device, success: false, payload: `user=alice&pass=${Math.random().toString(36).slice(2)}` });
      pushEvent('login_attempt', 'Failed login attempt for alice', { device });
    }
    const det = detectCrackingFromRecent(attempts);
    const id = Date.now();
    if (det.found) {
      pushAlert({ id, level: 'critical', message: 'Cracking / brute-force detected — lockout enforced', attempts: attempts.length, evidence: det.reasons });
      pushEvent('alert', 'Brute-force cracking detected', { attempts: attempts.length });
      speak('Multiple failed login attempts detected across devices. Behavioral fingerprint shows credential stuffing. Locking account.');
    }
  }

  function injectHijack() {
    const meta = { ja3: 'anomaly', prevJa3: 'normal', loc: 'unknown', prevLoc: 'Cairo', deviceId: 'device-99', prevDevice: 'device-2' };
    pushEvent('session', 'Session fingerprint anomaly observed', meta);
    const det = detectSessionHijack(meta);
    const id = Date.now();
    if (det.found) {
      pushAlert({ id, level: 'critical', message: 'Session hijack suspected — JA3/TLS fingerprint mismatch', meta, evidence: det.reasons });
      pushEvent('alert', 'Session hijack suspected', { meta });
      speak('Session hijack suspected. TLS JA3 fingerprint mismatch detected with tunneling behavior. Isolating session.');
    }
  }

  // flows
  btnRun.addEventListener('click', () => {
    btnRun.disabled = true; btnReset.disabled = false;
    pushEvent('sys', 'Behavioral analysis started');
    speak('Starting behavioral analysis: JA3, payload entropy, DOM mutation, and login pattern analysis.');
    setTimeout(() => {
      injectCracking(); injectSQLi(); injectXSS(); injectHijack();
      pushEvent('sys', 'Behavioral analysis finished');
      speak('Analysis complete. Alerts generated for detected threats.');
    }, 900);
  });

  btnReset.addEventListener('click', () => {
    events = []; alerts = []; renderTimeline(); renderAlerts();
    btnRun.disabled = false; btnReset.disabled = true;
    pushEvent('sys', 'System reset');
    speak('System reset complete. Ready for next simulation.');
  });

  btnCrack.addEventListener('click', injectCracking);
  btnSqli.addEventListener('click', injectSQLi);
  btnXss.addEventListener('click', injectXSS);
  btnHijack.addEventListener('click', injectHijack);

  // initial render
  renderTimeline();
  renderAlerts();

})();
