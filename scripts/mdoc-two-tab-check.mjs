import assert from 'node:assert/strict';
import { chromium } from 'playwright';

// Run against pnpm demo. Two real tabs of one isolated browser context share the real
// IndexedDB and the real Web Locks. The tabs load the wallet service without the app UI.
// Uses the installed Chrome; set SMOKE_BROWSER_PATH to run another Chromium build.
const ORIGIN = 'http://localhost:5184';
const MDL = 'mdoc-mdl-001';
const executablePath = process.env.SMOKE_BROWSER_PATH;
const browser = await chromium.launch({
  ...(executablePath ? { executablePath } : { channel: 'chrome' }),
  headless: true,
});

/** A context with an empty wallet and `count` tabs. */
async function openTabs(count, { webLocks = true } = {}) {
  const context = await browser.newContext();
  await context.route(`${ORIGIN}/__empty`, (route) =>
    route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>tab</title>' })
  );
  if (!webLocks) {
    await context.addInitScript(() => {
      Object.defineProperty(Navigator.prototype, 'locks', { value: undefined });
    });
  }
  const tabs = [];
  for (let i = 0; i < count; i++) {
    const tab = await context.newPage();
    await tab.goto(`${ORIGIN}/__empty`);
    await tab.evaluate(async () => {
      const { WalletService } = await import('/src/services/WalletService.ts');
      window.keys = await import('/src/utils/crypto-db.ts');
      window.wallet = new WalletService();
      window.open_ = () => window.wallet.initialize('123456');
    });
    tabs.push(tab);
  }
  return { context, tabs };
}

/** What is durably stored for the demo mDL, and whether credential and key belong together. */
const state = (tab) =>
  tab.evaluate(async (id) => {
    const listed = (await window.wallet.getCredentials()).some((c) => c.id === id);
    const key = (await window.keys.getKey(id)) !== undefined;
    return { listed, key, usable: listed && key && (await window.wallet.isDemoMdlUsable()) };
  }, MDL);

/** Stops this tab between the key write and the credential write of the demo mDL. */
const pauseAfterKeyWrite = (tab) =>
  tab.evaluate(() => {
    window.paused = false;
    const gate = new Promise((resolve) => (window.resume = resolve));
    let keyWritten = false;
    const put = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args) {
      if (this.name === 'holder_keys') keyWritten = true;
      return put.apply(this, args);
    };
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = async (...args) => {
      if (keyWritten) {
        window.paused = true;
        await gate;
      }
      return encrypt(...args);
    };
  });

/** Runs `action` in `other` while `seeding` is stopped half-way; returns whether it had to wait. */
async function raceWithSeeding(seeding, other, action) {
  await pauseAfterKeyWrite(seeding);
  const seeded = seeding.evaluate(() => window.open_());
  await seeding.waitForFunction(() => window.paused);
  const acted = other.evaluate(action, MDL);
  acted.catch(() => {});
  await other.waitForFunction(
    async () => (await navigator.locks.query()).pending.length === 1,
    undefined,
    { timeout: 3000 }
  );
  await seeding.evaluate(() => window.resume());
  await seeded;
  await acted;
}

try {
  {
    const { context, tabs } = await openTabs(2);
    await Promise.all(tabs.map((tab) => tab.evaluate(() => window.open_())));
    for (const tab of tabs) {
      assert.deepEqual(await state(tab), { listed: true, key: true, usable: true });
    }
    await context.close();
    console.log('PASS: two tabs starting together store one matching credential and key');
  }
  {
    const { context, tabs } = await openTabs(2);
    const [seeding, other] = tabs;
    await other.evaluate(() => window.open_());
    await other.evaluate((id) => window.wallet.deleteCredential(id), MDL);
    await raceWithSeeding(seeding, other, (id) => window.wallet.deleteCredential(id));
    assert.deepEqual(await state(other), { listed: false, key: false, usable: false });
    await context.close();
    console.log('PASS: a deletion waits for the other tab and then removes credential and key');
  }
  {
    const { context, tabs } = await openTabs(2);
    const [seeding, other] = tabs;
    await raceWithSeeding(seeding, other, () => window.wallet.resetWallet());
    const left = await other.evaluate(async (id) => (await window.keys.getKey(id)) !== undefined, MDL);
    const databases = await other.evaluate(async () =>
      (await indexedDB.databases()).map((db) => db.name)
    );
    assert.equal(left, false);
    assert.ok(!databases.includes('askmi_demo_wallet_v1'), 'vault deleted');
    await context.close();
    console.log('PASS: a reset waits for the other tab and leaves neither key nor vault');
  }
  {
    const { context, tabs } = await openTabs(2);
    const [hanging, other] = tabs;
    await other.evaluate(() => window.open_());
    await other.evaluate((id) => window.wallet.deleteCredential(id), MDL);
    await pauseAfterKeyWrite(hanging);
    const seeded = hanging.evaluate(() => window.open_());
    await hanging.waitForFunction(() => window.paused);
    const reset = () => window.wallet.resetWallet().then(() => 'wiped', (e) => e.name);
    assert.equal(await other.evaluate(reset), 'ResetBlockedError');
    assert.equal(
      await other.evaluate(() => window.wallet.getCredentials().catch((e) => e.message)),
      'Wallet locked'
    );
    await hanging.evaluate(() => window.resume());
    await seeded;
    assert.deepEqual(await state(hanging), { listed: true, key: true, usable: true });
    assert.equal(await other.evaluate(reset), 'wiped');
    assert.equal(
      await other.evaluate(async (id) => (await window.keys.getKey(id)) !== undefined, MDL),
      false
    );
    await context.close();
    console.log('PASS: a reset gives up on a hanging tab, deletes nothing, and works on retry');
  }
  {
    const { context, tabs } = await openTabs(2, { webLocks: false });
    const [first, second] = tabs;
    await Promise.all(tabs.map((tab) => tab.evaluate(() => window.open_())));
    assert.deepEqual(await state(first), { listed: false, key: false, usable: false });
    const error = await first.evaluate(() =>
      window.wallet.addMdocCredential('x', new Uint8Array(), 'd', 'i', []).catch((e) => e.name)
    );
    assert.equal(error, 'WebLocksRequiredError');
    await second.evaluate(() => window.wallet.resetWallet());
    const databases = await second.evaluate(async () =>
      (await indexedDB.databases()).map((db) => db.name)
    );
    assert.ok(!databases.includes('askmi_demo_wallet_v1'), 'vault deleted');
    await context.close();
    console.log('PASS: without Web Locks mdoc is refused and a reset still wipes the wallet');
  }
} finally {
  await browser.close();
}
