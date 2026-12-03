// Apply the saved palette before the first paint, including in the offline app.
(() => {
  const key = 'i2phone.theme';
  const root = document.documentElement;
  const chromeColor = document.querySelector('meta[name="theme-color"]');
  let button;

  function apply(value) {
    const light = value === 'light';
    root.dataset.theme = light ? 'light' : 'dark';
    chromeColor.content = light ? '#eff1f1' : '#080808';
    if (button) {
      button.setAttribute('aria-checked', String(light));
      button.title = light ? 'Switch to night theme' : 'Switch to day theme';
    }
  }

  let saved;
  try { saved = localStorage.getItem(key); } catch { /* Private browsing can disable storage. */ }
  apply(saved);
  document.addEventListener('DOMContentLoaded', () => {
    button = document.getElementById('theme-toggle');
    apply(root.dataset.theme);
    button.addEventListener('click', () => {
      apply(root.dataset.theme === 'dark' ? 'light' : 'dark');
      try { localStorage.setItem(key, root.dataset.theme); } catch { /* The tab still switches. */ }
    });
  });
  window.addEventListener('storage', event => {
    if (event.key === key || event.key === null) apply(event.newValue);
  });
})();
