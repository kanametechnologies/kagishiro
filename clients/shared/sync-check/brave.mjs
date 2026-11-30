import { setTimeout as pause } from 'node:timers/promises';
import { invoke } from './probe.mjs';
import { wait } from './browser.mjs';

// Public Settings UI only. Keep any chain code in the two new profiles and
// process memory. Never serialize page text, input values, or browser logs.
function ui(action, selector, value) {
  const roots = [document], matches = [];
  for (const root of roots) {
    for (const element of root.querySelectorAll('*')) {
      if (element.shadowRoot) roots.push(element.shadowRoot);
      if (element.matches(selector) && element.getClientRects().length > 0) matches.push(element);
    }
  }
  if (action === 'ids') return [...new Set(matches.map(x => x.localName + (x.id ? '#' + x.id : '')))];
  if (action === 'types' || action === 'findType') {
    const identify = x => {
      if (x.getAttribute('data-pref') === 'bookmarksSynced') return 'bookmarks';
      if (x.getAttribute('data-pref') === 'extensionsSynced') return 'extensions';
      const info = [x.id,x.getAttribute('data-pref'),x.getAttribute('data-type'),x.getAttribute('aria-labelledby'),
        x.getAttribute('aria-label'), x.closest('.cr-row')?.textContent.trim(), x.parentElement?.innerText].join(' ').toLowerCase();
      if (info.includes('bookmarks') && !info.includes('extensions')) return 'bookmarks';
      if (info.includes('extensions') && !info.includes('bookmarks')) return 'extensions';
      return null;
    };
    if (action === 'types') return matches.map(x => ({
      tag:x.localName, id:x.id, pref:x.getAttribute('data-pref'), type:x.getAttribute('data-type'),
      identified:identify(x), checked:x.checked, disabled:x.disabled,
    }));
    const toggle = matches.find(x => identify(x) === value);
    if (!toggle) return false;
    toggle.scrollIntoView({ block:'center', inline:'center' });
    const rect = toggle.getBoundingClientRect();
    return { checked:toggle.checked, disabled:toggle.disabled, x:rect.left + rect.width/2, y:rect.top + rect.height/2 };
  }
  const el = action === 'label' ? matches.find(x => new RegExp(value, 'i').test(x.textContent.trim())) : matches[0];
  if (!el) return false;
  if (action === 'click' || action === 'label') { if (el.disabled) return false; el.click(); return true; }
  if (action === 'read') return el.value || el.textContent.trim();
  if (action === 'input') { el.value = value; el.dispatchEvent(new Event('input',{ bubbles: true, composed:true })); return true; }
  return true;
}

export async function braveSync(source, target, round) {
  const pages = await Promise.all([source,target].map(p => p.browser.page('brave://settings/braveSync')));
  const [a,b] = pages;
  const events = [];
  const typeStates = [];
  const observations = [];
  const toggleSelector = 'cr-toggle,cr-checkbox,settings-toggle-button,brave-toggle,input[type=checkbox]';
  async function act(page, step, action, selector, arg) {
    const value = await wait(() => page(invoke(ui, action, selector, arg ?? null)), step, 6500);
    events.push(step);
    return value;
  }
  try {
    for (const [i, page] of pages.entries()) await act(page, 'open setup ' + i, 'click', '#brave-sync-setup');
    await act(a, 'start new chain', 'label','cr-button,button','start a new|start new');
    await act(a, 'choose computer', 'click','button.device.computer');
    let words = await act(a, 'source showed temporary join code', 'read','textarea.sync-code-text[readonly]');
    if (!/^(?:[a-z]+ ){23,24}[a-z]+$/.test(words.trim())) throw new Error('Unexpected code format at source');
    await act(b, 'enter existing chain', 'click','.actions > cr-button:not(.action-button)');
    await act(b, 'entered test chain code', 'input','textarea.sync-code-text:not([readonly])',words.trim());
    words = undefined;
    await act(a, 'confirm source chain', 'click','[slot="button-container"] cr-button.action-button');
    await b.expectJoinConfirmation();
    await act(b, 'confirm target join', 'click','[slot="button-container"] cr-button.action-button');
    await act(a, 'source configure controls appeared','exists','settings-brave-sync-configure');
    await act(b, 'target configure controls appeared','exists','settings-brave-sync-configure');
    async function showTypes(p) {
      if (!await p(invoke(ui, 'exists','settings-brave-sync-configure'))) await act(p,'open current chain settings','click','#brave-sync-setup');
      await act(p, 'sync type controls visible', 'exists','settings-sync-controls');
      await p(invoke(ui, 'click','cr-radio-button[name="customize-sync"]'));
      typeStates.push(await p(invoke(ui, 'types',toggleSelector)));
    }
    async function setTypes(p, on) {
      for (const type of ['bookmarks','extensions']) {
        let lastClick = 0;
        await wait(async () => {
          if (!await p(invoke(ui,'exists','settings-sync-controls'))) {
            await p(invoke(ui,'click','#brave-sync-setup'));
            await pause(450);
          }
          const control = await p(invoke(ui,'findType',toggleSelector,type));
          if (!control) return false;
          if (control.checked === on) return true;
          if (!control.disabled && Date.now() - lastClick > 1000) {
            await p.clickControl(control);
            lastClick = Date.now();
          }
          return false;
        }, type + '=' + on, 8500);
        events.push(type + '=' + on);
      }
    }
    async function measure(phase, notes, restart = false) {
      const result = await round(phase,notes,restart);
      observations.push(phase);
      return result;
    }
    await pause(900);
    for (const p of pages) { await showTypes(p); await setTypes(p,true); }
    const markers = await measure('enabled','Both public settings pages confirmed. Bookmarks and extensions selected.');
    await setTypes(b,false);
    await measure('type-disabled','Target bookmarks and extensions types disabled; source retains both toggles.');
    await setTypes(b,true);
    await measure('type-reenabled','Target bookmarks and extensions enabled again; fresh marker.');
    await measure('reconnected','Close target process, write fresh marker at source, reopen same target profile and test both ends.',true);
    return { events, joinConfirmation: b.confirmation, typeStates, markers };
  } catch (error) {
    if (events.includes('confirm target join') && !observations.includes('enabled'))
      await round('join-requested','Both ends submitted public UI pairing. See events for setup and data type confirmation.');
    if (events.includes('target configure controls appeared') && !observations.includes('reconnected'))
      await round('reconnected','Close target process, write a fresh marker, reopen the same target. Data type selection was not fully verified.',true);
    return { events, joinConfirmation: b.confirmation, typeStates, stoppedAt: error.message, controls: await Promise.all(pages.map(p => p(invoke(ui, 'ids',
      'cr-button,button,textarea,cr-dialog,settings-brave-sync-setup,settings-brave-sync-configure,[id*="sync" i]')).catch(() => ['unavailable']))) };
  }
}
