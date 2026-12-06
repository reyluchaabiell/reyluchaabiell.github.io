/* r3yshellz blog - vanilla JS, no dependencies.
   Security: DOM text is only ever written via textContent / createTextNode (no innerHTML),
   and there are no inline handlers, so a strict CSP (script-src 'self') works. */
(() => {
  'use strict';

  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- 1. Writeups: category filter + live search ---------- */
  const initFilter = () => {
    const category = document.getElementById('category-filter');
    const search = document.getElementById('search-input');
    const container = document.getElementById('writeups-container');
    if (!category || !search || !container) return;

    const status = document.getElementById('results-status');
    const empty = document.getElementById('no-results');
    // Read the DOM once; filtering afterwards only toggles `hidden`.
    const items = Array.from(container.querySelectorAll('.writeup-card'), el => ({
      el,
      category: (el.dataset.category || '').toUpperCase(),
      text: el.textContent.toLowerCase().replace(/\s+/g, ' '),
    }));

    const apply = () => {
      const wanted = category.value.toUpperCase();
      const query = search.value.toLowerCase().trim();
      let visible = 0;
      for (const item of items) {
        const show = (wanted === 'ALL' || item.category === wanted) && item.text.includes(query);
        if (item.el.hidden === show) item.el.hidden = !show;   // touch DOM only on change
        if (show) visible++;
      }
      empty.hidden = visible !== 0;
      status.textContent = `${visible} of ${items.length} writeup${items.length === 1 ? '' : 's'} shown`;
    };

    category.addEventListener('change', apply);
    search.addEventListener('input', apply);
    apply();
  };

  /* ---------- 2. Copy buttons: <button data-copy [data-copy-source="id"]> ---------- */
  const initCopy = () => {
    document.addEventListener('click', async (event) => {
      const btn = event.target.closest('[data-copy]');
      if (!btn) return;

      const label = btn.querySelector('.copy-label');
      const source = btn.dataset.copySource && document.getElementById(btn.dataset.copySource);
      const text = source ? source.textContent.trim() : window.location.href;

      let message;
      try {
        await navigator.clipboard.writeText(text);
        message = label.dataset.done || 'Copied!';
      } catch {
        message = 'Copy failed';
      }
      label.dataset.idle ||= label.textContent;
      label.textContent = message;               // aria-live region announces it
      clearTimeout(Number(btn.dataset.timer));
      btn.dataset.timer = setTimeout(() => { label.textContent = label.dataset.idle; }, 2000);
    });
  };

  /* ---------- 3. Terminal typing (profile hero) ----------
     The full text stays in the DOM the whole time (screen readers read it immediately and the
     layout never shifts); we only move a boundary between "typed" and "not yet typed" spans. */
  const typeLine = (el, msPerChar, keepCursor) => new Promise((resolve) => {
    const full = el.textContent.replace(/\s+/g, ' ').trim();
    const typed = document.createElement('span');
    const rest = document.createElement('span');
    const cursor = document.createElement('span');
    rest.className = 'typing-rest';
    cursor.className = 'terminal-cursor';
    cursor.setAttribute('aria-hidden', 'true');
    rest.textContent = full;
    el.textContent = '';
    el.append(typed, cursor, rest);

    let start = null;
    let shown = 0;
    const tick = (now) => {
      start ??= now;
      const n = Math.min(full.length, Math.floor((now - start) / msPerChar));
      if (n !== shown) {
        shown = n;
        typed.textContent = full.slice(0, n);
        rest.textContent = full.slice(n);
      }
      if (n < full.length) return requestAnimationFrame(tick);
      if (!keepCursor) cursor.remove();
      resolve();
    };
    requestAnimationFrame(tick);
  });

  const initTyping = async () => {
    const lines = document.querySelectorAll('.typing-text');
    if (prefersReducedMotion || lines.length === 0) return;
    for (let i = 0; i < lines.length; i++) {
      await typeLine(lines[i], Number(lines[i].dataset.speed) || 45, i === lines.length - 1);
    }
  };

  /* ---------- 4. Keyboard access for scrollable code blocks ---------- */
  const initCodeBlocks = () => {
    document.querySelectorAll('.prose pre').forEach((pre) => {
      if (pre.scrollWidth > pre.clientWidth) pre.tabIndex = 0;
    });
  };

  const init = () => { initFilter(); initCopy(); initTyping(); initCodeBlocks(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

// === RENDER DIAGRAM MERMAID + INTERACTIVE PAN & ZOOM (GITHUB-STYLE) ===
const mermaidBlocks = document.querySelectorAll('pre code.language-mermaid');

if (mermaidBlocks.length > 0) {
  import('https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs')
    .then(async ({ default: mermaid }) => {
      const sources = [];

      mermaidBlocks.forEach((block) => {
        const pre = block.parentElement;
        const sourceText = block.textContent;
        sources.push(sourceText);

        const container = document.createElement('pre');
        container.className = 'mermaid';
        container.textContent = sourceText;
        pre.replaceWith(container);
      });

      mermaid.initialize({
        startOnLoad: false,
        theme: 'dark',
        securityLevel: 'strict'
      });

      await mermaid.run({
        querySelector: '.mermaid'
      });

      document.querySelectorAll('pre.mermaid').forEach((mermaidEl, index) => {
        const svg = mermaidEl.querySelector('svg');
        if (!svg) return;

        svg.style.maxWidth = 'none';
        svg.removeAttribute('height');

        const wrapper = document.createElement('div');
        wrapper.className = 'mermaid-viewer';
        wrapper.setAttribute('tabindex', '0');
        wrapper.setAttribute('role', 'region');
        wrapper.setAttribute('aria-label', 'Interactive Mermaid Diagram');

        const viewport = document.createElement('div');
        viewport.className = 'mermaid-viewport';

        const stage = document.createElement('div');
        stage.className = 'mermaid-stage';

        mermaidEl.replaceWith(wrapper);
        stage.appendChild(svg);
        viewport.appendChild(stage);
        wrapper.appendChild(viewport);

        let scale = 1;
        let panX = 0;
        let panY = 0;
        let isDragging = false;
        let startX = 0;
        let startY = 0;

        const MIN_SCALE = 0.2;
        const MAX_SCALE = 10; // Maksimal zoom 1000%
        const PAN_STEP = 80;

        const hint = document.createElement('span');
        hint.className = 'mermaid-hint';

        const applyTransform = () => {
          stage.style.transform = `translate(${panX}px, ${panY}px) scale(${scale})`;
          hint.textContent = `Zoom: ${Math.round(scale * 100)}% · Drag to pan · Ctrl+Scroll or +/- to zoom`;
        };

        const resetView = () => {
          const vpRect = viewport.getBoundingClientRect();
          const svgRect = svg.getBoundingClientRect();
          const naturalWidth = svgRect.width / scale || 800;
          const naturalHeight = svgRect.height / scale || 220;

          scale = 1;
          panX = naturalWidth <= vpRect.width - 32
            ? (vpRect.width - naturalWidth) / 2
            : 20;
          panY = Math.max(20, (vpRect.height - naturalHeight) / 2);
          applyTransform();
        };

        // Zoom multiplikatif agar tetap responsif hingga 1000% dan fokus ke titik kursor/tengah
        const zoomByFactor = (factor, originX, originY) => {
          const vpRect = viewport.getBoundingClientRect();
          const cx = originX ?? vpRect.width / 2;
          const cy = originY ?? vpRect.height / 2;
          const newScale = Math.min(MAX_SCALE, Math.max(MIN_SCALE, +(scale * factor).toFixed(3)));
          if (newScale === scale) return;

          const ratio = newScale / scale;
          panX = cx - (cx - panX) * ratio;
          panY = cy - (cy - panY) * ratio;
          scale = newScale;
          applyTransform();
        };

        // Klik tahan & geser kursor (atas, bawah, kiri, kanan)
        viewport.addEventListener('pointerdown', (e) => {
          if (e.button !== 0 && e.pointerType === 'mouse') return;
          isDragging = true;
          startX = e.clientX - panX;
          startY = e.clientY - panY;
          viewport.classList.add('is-grabbing');
          viewport.setPointerCapture(e.pointerId);
        });

        viewport.addEventListener('pointermove', (e) => {
          if (!isDragging) return;
          panX = e.clientX - startX;
          panY = e.clientY - startY;
          applyTransform();
        });

        const stopDrag = (e) => {
          if (!isDragging) return;
          isDragging = false;
          viewport.classList.remove('is-grabbing');
          if (e.pointerId && viewport.hasPointerCapture(e.pointerId)) {
            viewport.releasePointerCapture(e.pointerId);
          }
        };

        viewport.addEventListener('pointerup', stopDrag);
        viewport.addEventListener('pointercancel', stopDrag);

        // Double-click untuk langsung perbesar 2.2x ke titik kursor (atau reset jika sudah besar)
        viewport.addEventListener('dblclick', (e) => {
          const vpRect = viewport.getBoundingClientRect();
          if (scale < 2.5) {
            zoomByFactor(2.2, e.clientX - vpRect.left, e.clientY - vpRect.top);
          } else {
            resetView();
          }
        });

        // Zoom tepat di posisi kursor lewat Ctrl+Scroll (atau langsung Scroll saat mode Fullscreen)
        viewport.addEventListener('wheel', (e) => {
          if (e.ctrlKey || e.metaKey || wrapper.classList.contains('is-fullscreen')) {
            e.preventDefault();
            const vpRect = viewport.getBoundingClientRect();
            const originX = e.clientX - vpRect.left;
            const originY = e.clientY - vpRect.top;
            zoomByFactor(e.deltaY < 0 ? 1.25 : 1 / 1.25, originX, originY);
          }
        }, { passive: false });

        const makeBtn = (label, svgPath, onClick) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'mermaid-ctrl-btn';
          btn.setAttribute('aria-label', label);
          btn.setAttribute('title', label);

          const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
          icon.setAttribute('viewBox', '0 0 24 24');
          icon.setAttribute('width', '16');
          icon.setAttribute('height', '16');
          icon.setAttribute('fill', 'none');
          icon.setAttribute('stroke', 'currentColor');
          icon.setAttribute('stroke-width', '2');
          icon.setAttribute('stroke-linecap', 'round');
          icon.setAttribute('stroke-linejoin', 'round');
          icon.setAttribute('aria-hidden', 'true');

          const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
          path.setAttribute('d', svgPath);
          icon.appendChild(path);
          btn.appendChild(icon);

          btn.addEventListener('click', (e) => {
            e.stopPropagation();
            onClick(btn);
          });
          return btn;
        };

        const topControls = document.createElement('div');
        topControls.className = 'mermaid-top-controls';

        const fsBtn = makeBtn('Toggle Fullscreen', 'M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7', () => {
          wrapper.classList.toggle('is-fullscreen');
          document.body.classList.toggle('mermaid-modal-open', wrapper.classList.contains('is-fullscreen'));
          requestAnimationFrame(resetView);
        });

        const copyBtn = makeBtn('Copy Mermaid Code', 'M9 9h11v11H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1', (btn) => {
          navigator.clipboard?.writeText(sources[index] || '');
          btn.classList.add('is-copied');
          setTimeout(() => btn.classList.remove('is-copied'), 1500);
        });

        topControls.append(fsBtn, copyBtn);

        const bottomControls = document.createElement('div');
        bottomControls.className = 'mermaid-bottom-controls';

        const dpad = document.createElement('div');
        dpad.className = 'mermaid-dpad';

        const upBtn = makeBtn('Pan Up', 'M18 15l-6-6-6 6', () => { panY += PAN_STEP; applyTransform(); });
        upBtn.classList.add('dpad-up');

        const leftBtn = makeBtn('Pan Left', 'M15 18l-6-6 6-6', () => { panX += PAN_STEP; applyTransform(); });
        leftBtn.classList.add('dpad-left');

        const resetBtn = makeBtn('Reset View', 'M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8M3 3v5h5', resetView);
        resetBtn.classList.add('dpad-reset');

        const rightBtn = makeBtn('Pan Right', 'M9 18l6-6-6-6', () => { panX -= PAN_STEP; applyTransform(); });
        rightBtn.classList.add('dpad-right');

        const downBtn = makeBtn('Pan Down', 'M6 9l6 6 6-6', () => { panY -= PAN_STEP; applyTransform(); });
        downBtn.classList.add('dpad-down');

        dpad.append(upBtn, leftBtn, resetBtn, rightBtn, downBtn);

        const zoomCol = document.createElement('div');
        zoomCol.className = 'mermaid-zoom-col';
        const zoomInBtn = makeBtn('Zoom In', 'M12 5v14M5 12h14', () => zoomByFactor(1.4));
        const zoomOutBtn = makeBtn('Zoom Out', 'M5 12h14', () => zoomByFactor(1 / 1.4));
        zoomCol.append(zoomInBtn, zoomOutBtn);

        bottomControls.append(dpad, zoomCol);
        wrapper.append(topControls, bottomControls, hint);

        wrapper.addEventListener('keydown', (e) => {
          if (e.key === 'Escape' && wrapper.classList.contains('is-fullscreen')) {
            wrapper.classList.remove('is-fullscreen');
            document.body.classList.remove('mermaid-modal-open');
            requestAnimationFrame(resetView);
          } else if (e.key === '+' || e.key === '=') {
            e.preventDefault();
            zoomByFactor(1.4);
          } else if (e.key === '-') {
            e.preventDefault();
            zoomByFactor(1 / 1.4);
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            panY += PAN_STEP;
            applyTransform();
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            panY -= PAN_STEP;
            applyTransform();
          } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            panX += PAN_STEP;
            applyTransform();
          } else if (e.key === 'ArrowRight') {
            e.preventDefault();
            panX -= PAN_STEP;
            applyTransform();
          }
        });

        requestAnimationFrame(resetView);
      });
    });
}


// === DYNAMIC STICKY STRIP TABLE OF CONTENTS (TOC) ===
document.addEventListener('DOMContentLoaded', () => {
    const articleContent = document.querySelector('.writeup-content');
    const tocNav = document.getElementById('toc-nav');

    if (!articleContent || !tocNav) return;

    const headings = articleContent.querySelectorAll('h2');
    if (headings.length === 0) {
        tocNav.parentElement.style.display = 'none';
        return;
    }

    tocNav.innerHTML = '';

    headings.forEach((heading, index) => {
        if (!heading.id) {
            heading.id = `section-${index + 1}`;
        }

        const headingId = heading.id;
        const headingText = heading.textContent;

        const tocLink = document.createElement('a');
        tocLink.href = `#${headingId}`;
        tocLink.className = 'toc-strip-item';
        tocLink.setAttribute('aria-label', headingText);

        const stripLine = document.createElement('span');
        stripLine.className = 'toc-strip';

        const stripLabel = document.createElement('span');
        stripLabel.className = 'toc-label';
        stripLabel.textContent = headingText;

        tocLink.appendChild(stripLine);
        tocLink.appendChild(stripLabel);
        tocNav.appendChild(tocLink);

        tocLink.addEventListener('click', (e) => {
            e.preventDefault();
            heading.scrollIntoView({ behavior: 'smooth', block: 'start' });
            history.pushState(null, '', `#${headingId}`);
        });
    });

    const tocLinks = tocNav.querySelectorAll('.toc-strip-item');
    
    const observerOptions = {
        root: null,
        rootMargin: '-20% 0px -60% 0px',
        threshold: 0
    };

    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                const activeId = entry.target.id;
                tocLinks.forEach(link => {
                    if (link.getAttribute('href') === `#${activeId}`) {
                        link.classList.add('active');
                    } else {
                        link.classList.remove('active');
                    }
                });
            }
        });
    }, observerOptions);

    headings.forEach(heading => observer.observe(heading));
});

// === WRITEUPS SORTING ===
document.addEventListener("DOMContentLoaded", () => {
    const container = document.getElementById("writeups-container");
    const sortSelect = document.getElementById("sort-select");

    if (!container || !sortSelect) return;

    function sortCards(direction) {
        const cards = Array.from(
            container.querySelectorAll(".writeup-card")
        );

        cards.sort((a, b) => {
            const dateA = a.dataset.date || "";
            const dateB = b.dataset.date || "";

            // ISO dates: YYYY-MM-DD can be compared lexicographically.
            if (!dateA) return 1;
            if (!dateB) return -1;

            return direction === "asc"
                ? dateA.localeCompare(dateB)
                : dateB.localeCompare(dateA);
        });

        // Move existing DOM elements, preserving filter state.
        container.replaceChildren(...cards);
    }

    // Apply the selected sorting immediately.
    sortCards(sortSelect.value);

    // Re-sort whenever the dropdown changes.
    sortSelect.addEventListener("change", () => {
        sortCards(sortSelect.value);
    });
});
