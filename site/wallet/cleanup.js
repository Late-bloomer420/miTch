/* global document, indexedDB, localStorage, navigator, sessionStorage, setTimeout, clearTimeout, URL */
(function () {
  'use strict';

  // Exact IndexedDB databases owned by @askmi/wallet-pwa and its packages.
  // Never sweeps arbitrary databases on the shared late-bloomer420.github.io origin.
  var KNOWN_IDB_DATABASES = [
    'mitch_wallet_v1',
    'mitch_holder_keys_v1',
    'askmi_passkey_db',
    'mitch_audit_log',
    'askmi-audit-log',
    'askmi_demo_wallet_v1',
    'askmi_demo_holder_keys_v1',
  ];

  // Exact localStorage keys owned by the retired Wallet PWA.
  // Intentionally excludes landing-page keys (`askmi_passkey`, `askmi_theme`) and
  // any keys belonging to unrelated repositories on late-bloomer420.github.io.
  var WALLET_LOCAL_STORAGE_KEYS = [
    'askmi_user_policy',
    'askmi_passkey_registration',
    'askmi_identity_key_registration',
    '__askmi_policy_manifest_v1',
    'askmi.visibilityPanelDismissed',
    'askmi.passkeyReRegisterPromptDismissed',
  ];

  // Exact sessionStorage keys owned by the retired Wallet PWA.
  // Intentionally excludes unprefixed generic keys (e.g. `guidedDemoCompleted`,
  // which is tab-scoped and could collide with another repository on this origin).
  var WALLET_SESSION_STORAGE_KEYS = ['askmi_webauthn_session', 'mitch_consent_receipt_history'];

  function readStorageSafely(getter) {
    try {
      var storage = getter();
      return storage || null;
    } catch (_err) {
      return null;
    }
  }

  function removeExactWebStorage(getter, allowedKeys) {
    var removed = [];
    var storage = readStorageSafely(getter);
    if (!storage) {
      return { removed: removed, unavailable: true };
    }
    try {
      for (var i = 0; i < allowedKeys.length; i += 1) {
        var key = allowedKeys[i];
        if (storage.getItem(key) !== null) {
          storage.removeItem(key);
          removed.push(key);
        }
      }
      return { removed: removed, unavailable: false };
    } catch (_err) {
      return { removed: removed, unavailable: true };
    }
  }

  function deleteSingleDatabase(idb, name) {
    return new Promise(function (resolve) {
      var settled = false;
      function finish(status) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ name: name, status: status });
      }

      var timer = setTimeout(function () {
        finish('blocked');
      }, 3000);

      try {
        var req = idb.deleteDatabase(name);
        req.onsuccess = function () {
          finish('deleted');
        };
        req.onerror = function () {
          finish('error');
        };
        req.onblocked = function () {
          finish('blocked');
        };
      } catch (_err) {
        finish('error');
      }
    });
  }

  function isLegacyWalletSwScope(scope) {
    try {
      var parsed = new URL(String(scope || ''));
      var pathname = parsed.pathname || '';
      return pathname === '/miTch/wallet' || pathname.indexOf('/miTch/wallet/') === 0;
    } catch (_err) {
      return false;
    }
  }

  async function unregisterLegacyWalletServiceWorkers() {
    var sw = readStorageSafely(function () {
      return typeof navigator !== 'undefined' ? navigator.serviceWorker : null;
    });
    if (!sw || typeof sw.getRegistrations !== 'function') {
      return { unregistered: 0, supported: false };
    }

    try {
      var regs = await sw.getRegistrations();
      var unregistered = 0;
      for (var i = 0; i < regs.length; i += 1) {
        if (isLegacyWalletSwScope(regs[i] && regs[i].scope)) {
          var ok = await regs[i].unregister();
          if (ok) unregistered += 1;
        }
      }
      return { unregistered: unregistered, supported: true };
    } catch (_err) {
      return { unregistered: 0, supported: false };
    }
  }

  function renderStatus(container, summaryText, items, hasWarning) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    container.className = hasWarning ? 'status warn' : 'status ok';
    container.hidden = false;

    var heading = document.createElement('strong');
    heading.textContent = summaryText;
    container.appendChild(heading);

    var list = document.createElement('ul');
    for (var i = 0; i < items.length; i += 1) {
      var li = document.createElement('li');
      li.textContent = items[i];
      list.appendChild(li);
    }
    container.appendChild(list);
  }

  async function runCleanup() {
    var btn = document.getElementById('cleanup-btn');
    var statusEl = document.getElementById('cleanup-status');
    if (!btn || !statusEl) return;

    btn.disabled = true;
    try {
      var idb = readStorageSafely(function () {
        return typeof indexedDB !== 'undefined' ? indexedDB : null;
      });
      var dbResults = [];
      var idbAvailable = Boolean(idb && typeof idb.deleteDatabase === 'function');
      if (idbAvailable) {
        for (var i = 0; i < KNOWN_IDB_DATABASES.length; i += 1) {
          dbResults.push(await deleteSingleDatabase(idb, KNOWN_IDB_DATABASES[i]));
        }
      }

      var deletedCount = 0;
      var blockedNames = [];
      var errorNames = [];
      for (var k = 0; k < dbResults.length; k += 1) {
        if (dbResults[k].status === 'deleted') deletedCount += 1;
        else if (dbResults[k].status === 'blocked') blockedNames.push(dbResults[k].name);
        else errorNames.push(dbResults[k].name);
      }

      var localRes = removeExactWebStorage(function () {
        return typeof localStorage !== 'undefined' ? localStorage : null;
      }, WALLET_LOCAL_STORAGE_KEYS);
      var sessionRes = removeExactWebStorage(function () {
        return typeof sessionStorage !== 'undefined' ? sessionStorage : null;
      }, WALLET_SESSION_STORAGE_KEYS);
      var swRes = await unregisterLegacyWalletServiceWorkers();

      var hasWarning =
        !idbAvailable ||
        blockedNames.length > 0 ||
        errorNames.length > 0 ||
        localRes.unavailable ||
        sessionRes.unavailable;

      var items = [];
      if (!idbAvailable) {
        items.push('IndexedDB is unavailable in this browser context.');
      } else {
        items.push(
          'IndexedDB: ' +
            deletedCount +
            ' wallet database target(s) cleared' +
            (blockedNames.length > 0
              ? '; blocked (close other tabs on this origin and retry): ' + blockedNames.join(', ')
              : '') +
            (errorNames.length > 0 ? '; failed: ' + errorNames.join(', ') : '') +
            '.'
        );
      }
      items.push(
        localRes.unavailable
          ? 'localStorage: unavailable in this browser context.'
          : 'localStorage: removed ' + localRes.removed.length + ' legacy wallet key(s).'
      );
      items.push(
        sessionRes.unavailable
          ? 'sessionStorage: unavailable in this browser context.'
          : 'sessionStorage: removed ' + sessionRes.removed.length + ' legacy wallet key(s).'
      );
      items.push(
        swRes.supported
          ? 'Service Workers under /miTch/wallet/: ' + swRes.unregistered + ' unregistered.'
          : 'Service Workers: not supported or unavailable in this context.'
      );

      var headline = hasWarning
        ? 'Cleanup finished with warnings — see details below.'
        : 'Legacy AskMI wallet data cleared from this origin.';

      renderStatus(statusEl, headline, items, hasWarning);
    } finally {
      btn.disabled = false;
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('cleanup-btn');
    if (btn) {
      btn.addEventListener('click', function () {
        void runCleanup();
      });
    }
  });
})();
