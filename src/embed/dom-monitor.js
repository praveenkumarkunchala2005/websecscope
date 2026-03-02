(function () {
  if (window.__websecscope_dom_loaded__) return;
  window.__websecscope_dom_loaded__ = true;

  console.log('[WebSecScope] Script loaded');
  const OVERLAY_ID = '__websecscope_overlay__';
  const TRUSTED_TAGS = ['SCRIPT', 'STYLE', 'LINK', 'META'];
  const OBSERVE_DELAY_MS = 500;
  const showOverlay = (context) => {
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) return;
    const overlay = document.createElement('div');
    overlay.id = OVERLAY_ID;
    overlay.style.cssText = `
      position: fixed; inset: 0;
      background: rgba(0, 0, 0, 0.9);
      color: white;
      display: flex; flex-direction: column;
      align-items: center; justify-content: center;
      z-index: 999999;
      font-family: sans-serif;
    `;
    overlay.innerHTML = `
      <h1 style="font-size: 2em;">${context}</h1>
      <p style="max-width: 600px; text-align: center; margin-top: 1rem;">
        Suspicious changes were made to the page. Interaction has been disabled for your safety.
      </p>
    `;
    document.body.appendChild(overlay);
    document.body.style.pointerEvents = 'none';
    document.body.style.userSelect = 'none';
    console.warn('[WebSecScope] Overlay activated');
  };

  const trigger = (context) => {
    if (!window.__websecscope_dom_triggered__) {
      window.__websecscope_dom_triggered__ = true;
      showOverlay(context);
      lockDOM();
    }
  };

  const isSuspiciousMutation = (mutation) => {
    if (mutation.target?.id === OVERLAY_ID) return false;

    for (const node of mutation.addedNodes) {
      if (node.nodeType === Node.ELEMENT_NODE) {
        const tag = node.tagName;
        if (!TRUSTED_TAGS.includes(tag)) {
          console.warn('[WebSecScope] Suspicious tag added:', tag);
          return true;
        }
        if (node.id?.startsWith('crx_') || node.className?.includes('extension')) {
          console.warn('[WebSecScope] Suspicious extension-like node detected');
          return true;
        }
      }
    }

    for (const node of mutation.removedNodes) {
      if (node.nodeType === Node.ELEMENT_NODE) {
        const tag = node.tagName;
        if (!TRUSTED_TAGS.includes(tag)) {
          console.warn('[WebSecScope] Suspicious tag removed:', tag);
          return true;
        }
      }
    }

    return false;
  };

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (isSuspiciousMutation(m)) {
        console.warn('[WebSecScope] Suspicious DOM mutation detected:', m);
        trigger("⚠️ DOM Tampering Detected");
        break;
      }
    }
  });

  const startObserving = () => {
    setTimeout(() => {
      const body = document.body;
      if (body) {
        console.log('[WebSecScope] Starting DOM observer...');
        observer.observe(body, { childList: true, subtree: true });
      } else {
        console.error('[WebSecScope] document.body not available!');
      }
    }, OBSERVE_DELAY_MS);
  };

  const lockDOM = () => {
    console.log('[WebSecScope] Locking down DOM APIs...');
    window.__websecscope_dom_locked__ = true;

    const noop = () => {
      console.warn('[WebSecScope] DOM mutation attempt blocked');
      throw new Error('DOM is locked by WebSecScope');
    };

    const methods = [
      'appendChild', 'removeChild', 'insertBefore', 'replaceChild',
      'append', 'prepend', 'after', 'before', 'replaceWith'
    ];

    methods.forEach(method => {
      try {
        Element.prototype[method] = noop;
        Node.prototype[method] = noop;
      } catch (e) {}
    });

    ['createElement', 'createTextNode', 'createDocumentFragment'].forEach(method => {
      try {
        document[method] = noop;
      } catch (e) {}
    });

    try {
      Object.freeze(document.body);
      Object.freeze(document.head);
      Object.freeze(document);
    } catch (e) {
      console.warn('[WebSecScope] Freezing DOM failed:', e);
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startObserving);
  } else {
    startObserving();
  }

  // Network Surveillance (fetch, XHR)
  const isSensitive = (data) => {
    const sensitiveKeys = ['password', 'token', 'secret', 'auth', 'authorization', 'bearer', 'cookie'];
    try {
      const str = typeof data === 'string' ? data : JSON.stringify(data);
      return sensitiveKeys.some(k => str.includes(k));
    } catch {
      return false;
    }
  };

  const originalFetch = window.fetch;
  window.fetch = (...args) => {
    const [url, opts] = args;
    if (isSensitive(opts?.body)) {
      console.warn('[WebSecScope] Suspicious fetch:', url, opts?.body);
      trigger("⚠️ Sensitive Information's Suspicious fetch");
    }
    return originalFetch(...args);
  };

  const originalSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    if (isSensitive(body)) {
      console.warn('[WebSecScope] Suspicious XHR payload:', body);
      trigger("⚠️ Sensitive Information's Suspicious XHR payload");
    }
    return originalSend.apply(this, arguments);
  };
})();
