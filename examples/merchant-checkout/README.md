# Händler-Checkout: isolierte Browser-Vorschau

Eine Entscheidung für einen fiktiven 18+-Artikel: QR anzeigen, in der
Wallet freigeben oder abbrechen, **Ergebnis prüfen**. Ein bestätigter Fall
erscheint nur dann als freigegeben, wenn das bestehende Händler-SDK die
Signatur des Händlerbelegs geprüft hat. Unter 18, nicht prüfbar und
abgebrochen sind unterschiedliche Ergebnisse.

Kein Teil der öffentlichen Website, kein deploybarer Dienst und keine
Anbindung an eine normale Kasse. Die Vorschau läuft nur im Browser-Test:
Die HTTPS-Ursprünge werden im Test abgefangen. Ein lokaler Fixture-Server
ohne Listener ruft den gebauten Worker und das Händler-SDK direkt auf,
verwendet dessen Session-Durable-Object-Klasse mit SQLite im Speicher und
gibt an den Checkout nur Prüfstatus und Belegstatus zurück. Die Wallet
erhält weder den Händlerbeleg noch dessen Schlüssel. Es werden keine
produktiven Anfragen gestellt. Die beiden Checkout-Funktionen
`/start` und `/check` sind rein interne Fixture-Routen; kein neuer
öffentlicher API-Vertrag entsteht.

**Zwischenstand im Browser:** Der Testverlauf ist kein Audit-Log und kein
Belegarchiv. Er speichert maximal acht synthetische Ergebnisse mit
Kalendertag, ohne Sitzungs-ID, QR, Personendaten oder Beleg. Er bleibt
nach Neuladen sichtbar und ist über »Verlauf löschen« entfernbar.
Eine laufende Sitzung bleibt nur im Speicher des Tabs und wird nach
Neuladen nicht wieder verbunden. Fiktive Sessions und Schlüssel auf der
Serverseite sind flüchtig. Der Beleg belegt eine Entscheidung, keine
rechtliche Konformität, tatsächliche Löschung oder externe Aufbewahrung.

## Ausführen

Vom Repository-Root aus mit Node 24, Corepack/pnpm und Chromium:

```sh
corepack pnpm install --frozen-lockfile
corepack pnpm --filter @askmi/wallet-pwa^... build
VITE_BASE_PATH=/ \
VITE_ISSUER_URL=https://askmi-live-api.askmi.workers.dev \
VITE_TSL_URL=https://askmi-live-api.askmi.workers.dev/v1/eudi-lotl.json \
VITE_VERIFIER_URL=https://askmi-live-api.askmi.workers.dev/askmi/connect/sessions \
  corepack pnpm --filter @askmi/wallet-pwa build
corepack pnpm --filter @askmi/live-api-worker build
corepack pnpm exec playwright install chromium
node examples/merchant-checkout/browser-smoke.mjs
```

Der Browserlauf testet vier neue Sessions, virtuelle Passkeys,
Händlerbeleg mit anderem Händler als Gegenprobe, lokalen Verlauf,
Löschen und das mobile Layout. Er wiederholt keine
Produktions- oder Kamera-Abnahme. Mit `--headed` lässt sich die
kurze Browsersequenz auf einem Rechner mit grafischer Oberfläche
beobachten. `CHROMIUM_EXECUTABLE` kann auf ein vorhandenes Chromium
zeigen. Optional: `SHOT_DIR=/pfad` speichert Screenshots. Mit
`--decode-qr` und einem Python mit Pillow und ZXing-C++ wird die
Navigation aus dem gerenderten QR-Bild statt über den danebenstehenden
Link ausgelöst. `QR_PYTHON` kann auf den passenden Interpreter zeigen.

Siehe [QA-Nachtrag](QA.md) für Ablauf und Ergebnis; [[#418] HTTPS-Wallet
und Händler-SDK](https://github.com/Late-bloomer420/miTch/pull/418) bleiben
die Basis.
