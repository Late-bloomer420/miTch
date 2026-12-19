/* global document, indexedDB, localStorage, navigator, sessionStorage, setTimeout, clearTimeout */
(function () {
  'use strict';

  // Known IndexedDB databases created by @askmi/wallet-pwa and its packages.
  var KNOWN_IDB_DATABASES = [
    'mitch_wallet_v1',
    'mitch_holder_keys_v1',
    'askmi_passkey_db',
    'mitch_audit_log',
    'askmi-audit-log',
    'askmi_demo_wallet_v1',
    'askmi_demo_holder_keys_v1',
  ];

  // Scoped matcher so cleanup on the shared late-bloomer420.github.io origin never
  // wipes storage belonging to unrelated GitHub Pages repositories.
  var ASKMI_PREFIX_RE = /^(?:__)?(?:askmi|mitch)[._-]/i;
  var EXTRA_EXACT_STORAGE_KEYS = { guidedDemoCompleted: true };

  function isAskmiStorageName(name) {
    return (
      typeof name === 'string' &&
      (ASKMI_PREFIX_RE.test(name) ||
        Object.prototype.hasOwnProperty.call(EXTRA_EXACT_STORAGE_KEYS, name))
    );
  }

  function removeScopedWebStorage(storage) {
    var removed = [];
    if (!storage) {
      return { removed: removed, unavailable: true };
    }
    try {
      var keys = [];
      for (var i = 0; i < storage.length; i += 1) {
        var key = storage.key(i);
        if (key !== null && isAskmiStorageName(key)) {
          keys.push(key);
        }
      }
      for (var j = 0; j < keys.length; j += 1) {
        storage.removeItem(keys[j]);
        removed.push(keys[j]);
      }
      return { removed: removed, unavailable: false };
    } catch (_err) {
      return { removed: removed, unavailable: true };
    }
  }

  function deleteSingleDatabase(name) {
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
        var req = indexedDB.deleteDatabase(name);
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

  async function collectTargetDatabases() {
    var seen = Object.create(null);
    var targets = [];
    for (var i = 0; i < KNOWN_IDB_DATABASES.length; i += 1) {
      var known = KNOWN_IDB_DATABASES[i];
      if (!seen[known]) {
        seen[known] = true;
        targets.push(known);
      }
    }

    if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
      try {
        var existing = await indexedDB.databases();
        for (var j = 0; j < existing.length; j += 1) {
          var dbName = existing[j] && existing[j].name;
          if (dbName && ASKMI_PREFIX_RE.test(dbName) && !seen[dbName]) {
            seen[dbName] = true;
            targets.push(dbName);
          }
        }
      } catch (_err) {
        // Browsers may restrict indexedDB.databases(); fall back to KNOWN_IDB_DATABASES.
      }
    }

    return targets;
  }

  async function unregisterLegacyWalletServiceWorkers() {
    if (
      typeof navigator === 'undefined' ||
      !navigator.serviceWorker ||
      typeof navigator.serviceWorker.getRegistrations !== 'function'
    ) {
      return { unregistered: 0, supported: false };
    }

    try {
      var regs = await navigator.serviceWorker.getRegistrations();
      var unregistered = 0;
      for (var i = 0; i < regs.length; i += 1) {
        var scope = String(regs[i].scope || '');
        if (scope.indexOf('/miTch/wallet') !== -1 || scope.indexOf('/wallet/') !== -1) {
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
      var dbResults = [];
      var idbAvailable = typeof indexedDB !== 'undefined';
      if (idbAvailable) {
        var targets = await collectTargetDatabases();
        for (var i = 0; i < targets.length; i += 1) {
          dbResults.push(await deleteSingleDatabase(targets[i]));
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

      var localRes = removeScopedWebStorage(
        typeof localStorage !== 'undefined' ? localStorage : null
      );
      var sessionRes = removeScopedWebStorage(
        typeof sessionStorage !== 'undefined' ? sessionStorage : null
      );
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
            ' AskMI/miTch database target(s) cleared' +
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
          : 'localStorage: removed ' + localRes.removed.length + ' AskMI/miTch key(s).'
      );
      items.push(
        sessionRes.unavailable
          ? 'sessionStorage: unavailable in this browser context.'
          : 'sessionStorage: removed ' + sessionRes.removed.length + ' AskMI/miTch key(s).'
      );
      items.push(
        swRes.supported
          ? 'Service Workers under wallet path: ' + swRes.unregistered + ' unregistered.'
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
