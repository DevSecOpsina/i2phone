// The choice belongs to this browser origin and applies to the next outgoing call.
const KEY = 'i2phone.voice-choice.v1';
const choices = ['masked', 'natural'];
let tabPreference = null;

function preference() {
  if (tabPreference !== null) return tabPreference;
  try {
    const saved = localStorage.getItem(KEY);
    return choices.includes(saved) ? saved : 'ask';
  } catch { return 'ask'; }
}

function remember(value) {
  try {
    if (value === 'ask') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, value);
    tabPreference = null;
  } catch { tabPreference = value; }
}

export function voiceChoice(dialog, setting, onSelect = () => {}) {
  const checkbox = dialog.querySelector('input');
  const sync = () => { setting.value = preference(); };
  sync();
  setting.addEventListener('change', () => remember(setting.value));
  window.addEventListener('storage', sync);
  let pending = null;
  // The close event may run after transient user activation has expired.
  // Prepare audio directly in the chosen button's click handler instead.
  dialog.addEventListener('click', event => {
    const button = event.target.closest('button');
    if (pending && button && choices.includes(button.value)) onSelect(button.value);
  });
  dialog.addEventListener('close', () => {
    if (!pending) return;
    const choice = choices.includes(dialog.returnValue) ? dialog.returnValue : null;
    if (choice && checkbox.checked) {
      remember(choice);
      sync();
    }
    const finish = pending;
    pending = null;
    finish(choice);
  });
  return {
    choose() {
      if (pending) return null;
      const saved = preference();
      if (saved !== 'ask') {
        onSelect(saved);
        return saved;
      }
      checkbox.checked = false;
      dialog.returnValue = '';
      dialog.showModal();
      return new Promise(resolve => { pending = resolve; });
    },
    cancel() {
      if (dialog.open) dialog.close('cancel');
    },
  };
}
