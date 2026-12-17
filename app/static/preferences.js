(() => {
  'use strict';
  const root = document.documentElement;
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  let theme = 'system';
  try {
    theme = localStorage.getItem('nethub-theme') || 'system';
  } catch (_) { /* Use defaults when storage is unavailable. */ }

  function remember(key, value) {
    try { localStorage.setItem(key, value); } catch (_) { /* Apply on this page. */ }
  }

  function applyColor() {
    const dark = theme === 'dark' || (theme !== 'light' && media.matches);
    root.dataset.theme = dark ? 'dark' : 'light';
    const button = document.querySelector('[data-theme-toggle]');
    if (button) {
      button.setAttribute('aria-checked', String(dark));
      button.setAttribute('aria-label', window.nethubT('深色模式'));
      button.title = window.nethubT(dark ? '切换浅色主题' : '切换深色主题');
      button.querySelector('.theme-switch-label').textContent = window.nethubT(dark ? '深色' : '浅色');
    }
  }

  function trackHeaderHeight(header) {
    const setHeaderHeight = () => {
      const height = Math.ceil(header.getBoundingClientRect().height);
      root.style.setProperty('--site-header-height', height + 'px');
    };
    setHeaderHeight();
    new ResizeObserver(setHeaderHeight).observe(header);
  }

  function setupLanguageSwitch(header) {
    const control = document.querySelector('.language-toggle');
    const key = 'nethub-language-position';
    const sections = Array.from(document.querySelectorAll('main section'));
    const disclosures = Array.from(document.querySelectorAll('main details'));
    function savePosition(destination) {
      const url = new URL(destination);
      const readingLine = header.getBoundingClientRect().bottom + 24;
      const section = sections.find(el => {
        const rect = el.getBoundingClientRect();
        return rect.top <= readingLine && rect.bottom > readingLine;
      });
      const position = {
        path: url.pathname, language: url.searchParams.get('lang'),
        x: window.scrollX, y: window.scrollY,
        atBottom: window.scrollY > 0 && window.scrollY + window.innerHeight >= root.scrollHeight - 1,
        section: sections.indexOf(section), top: section?.getBoundingClientRect().top,
        open: disclosures.map(el => el.open),
      };
      try { sessionStorage.setItem(key, JSON.stringify(position)); } catch (_) { /* Follow the regular link. */ }
    }

    let position;
    try {
      position = JSON.parse(sessionStorage.getItem(key));
      sessionStorage.removeItem(key);
    } catch (_) { /* Storage is optional. */ }
    if (position && position.path === location.pathname && position.language === root.lang.split('-')[0]) {
      disclosures.forEach((el, index) => { if (position.open[index]) el.open = true; });
      const restore = () => {
        const section = sections[position.section];
        let y = position.y;
        if (position.atBottom) y = root.scrollHeight;
        else if (y > 0 && section) y = window.scrollY + section.getBoundingClientRect().top - position.top;
        window.scrollTo({ left: position.x, top: y, behavior: 'instant' });
      };
      restore();
      // Native fragment navigation can run after DOMContentLoaded.
      window.addEventListener('pageshow', restore, { once: true });
    }

    if (control.form) {
      control.form.addEventListener('submit', () => savePosition(control.form.action));
    } else {
      const syncHash = () => { control.hash = location.hash; };
      syncHash();
      window.addEventListener('hashchange', syncHash);
      control.addEventListener('click', event => {
        if (!event.defaultPrevented && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
          savePosition(control.href);
        }
      });
    }
  }

  applyColor();
  media.addEventListener('change', applyColor);
  document.addEventListener('DOMContentLoaded', () => {
    remember('nethub-language', root.lang === 'en' ? 'en' : 'zh');
    applyColor();
    const header = document.querySelector('.site-header');
    trackHeaderHeight(header);
    setupLanguageSwitch(header);
    const themeSwitch = document.querySelector('[data-theme-toggle]');
    themeSwitch.hidden = false;
    themeSwitch.addEventListener('click', () => {
      theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      remember('nethub-theme', theme);
      applyColor();
    });
    // Email confirmations and older bookmarks still use account fragments.
    if (location.hash) {
      const links = document.querySelectorAll('.account-nav [data-account-view]');
      const match = Array.from(links).find(link => link.dataset.accountView === location.hash.slice(1));
      if (match) {
        if (match.hasAttribute('aria-current')) history.replaceState(history.state, '', match.href);
        else location.replace(match.href);
      }
    }
    const menu = document.querySelector('details.nav-account');
    if (menu) {
      document.addEventListener('click', (event) => {
        if (menu.open && !menu.contains(event.target)) menu.open = false;
      });
      menu.addEventListener('focusout', (event) => {
        if (event.relatedTarget && !menu.contains(event.relatedTarget)) menu.open = false;
      });
      menu.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && menu.open) {
          menu.open = false;
          menu.querySelector('summary').focus();
        }
      });
    }
  });
})();
