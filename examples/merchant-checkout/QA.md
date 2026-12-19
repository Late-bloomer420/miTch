# QA · Händleransicht · 19. Dezember 2026

**Umfang:** Additive Vorschau auf [#418 bei `70a1a10f`](https://github.com/Late-bloomer420/miTch/commit/70a1a10fb73388d94c7be69a017ac2af5f5c50a2).
Linux, Chromium 158.0.8127.0 / Playwright 1.58.2, Node 24.24.0, pnpm
10.34.9. Browser mit fiktivem Shop, gebauter Wallet, gebündeltem Worker
und bestehendem Händler-SDK hinter der abgeschotteten Testintegration.
Keine Änderungen an der öffentlichen Demo, am Wallet-Menü oder an der
veröffentlichten Verifier-API.

## Was tatsächlich geprüft wurde

1. **Wallet-QR erstellen.** Die Vorschau zeigt Ablauf und Wallet-Link.
   Ein Belegabruf vor der Entscheidung liefert `pending`. Die vier
   gerenderten Codes wurden mit ZXing-C++ 3.0.0 dekodiert und mit dem
   angezeigten Wallet-Link verglichen. Die Navigation benutzte die
   dekodierte Adresse in einem getrennten Chromium-Kontext mit
   iPhone-Abmessungen und virtuellem Passkey.
2. **In der Wallet abschließen.** Drei fiktive Berechtigungsnachweise
   wurden ausgestellt und präsentiert; beim Abbruch fanden weder
   Ausstellung noch Präsentation statt. Der Browser-Test wartet auf
   die Antwort der Wallet, bevor der Händler das Ergebnis abruft.
3. **Ergebnis prüfen.** Die sichtbare Meldung wurde separat mit dem
   Worker-Ergebnis und der SDK-Antwort abgeglichen:

   | Fall | Checkout | Beleg für den richtigen Händler |
   | --- | --- | --- |
   | 18+ | Freigabe bestätigt | `ready`, SDK bestätigt die Signatur |
   | Unter 18 | Altersgrenze nicht erfüllt | `terminal`, kein Beleg |
   | Widerrufen | Nachweis nicht prüfbar | `terminal`, kein Beleg |
   | Abbruch in der Wallet | In der Wallet abgebrochen | `terminal`, kein Beleg |

   Ein zweiter Testhändler erhielt in allen Abrufen `not_found`.
   An das Checkout-JavaScript gingen Prüfergebnis und Belegstatus,
   aber weder Beleg-JWS noch Beleg-Hash.
4. **Testverlauf prüfen.** Alle vier Ergebnisse waren nach Reload
   vorhanden. Im Browserspeicher standen ausschließlich Kalendertag
   und Ergebnis; keine Handoff-Daten, Sitzungs-ID, Präsentation,
   Geburtsdaten oder Belege. »Verlauf löschen« entfernte den Eintrag
   aus dem Browserspeicher, auch nach erneutem Laden.
5. **Kompakte Breite.** Bei 390 px kein horizontales Überlaufen,
   Tastaturfokus erreichte die Oberfläche. Keine Page Errors im
   Chromium-Lauf. Dies ist keine vollständige Barrierefreiheitsprüfung.

[Maschinenlesbarer Testnachweis](results.json).
Der Browserlauf belegt keinen physischen Kamerascan, keine native oder
EU-Wallet-Interop, keine produktive Bestellverarbeitung und keine
Aussage über fremde Logs oder Löschung.

## Nächster Schritt im Wallet-Menü

Kein weiteres Audit-Dashboard: **Trace → Sent** ist bereits die passende
Ansicht für gesendete Daten. Vom **Sovereignty Center** direkt mit
»Wer hat was gesehen?« dorthin verlinken. Den bisherigen Menüpunkt
**Audit** in **Lokale Diagnose** umbenennen: Er zeigt derzeit lokale
Textmeldungen, keinen strukturierten Händler-Beleg. Pro Transaktion
in Trace eine Detailzeile mit:

- **Empfänger und Zweck:** Empfänger aus Sicht der Wallet; welcher Zweck
  vom Anfragenden angegeben wurde. Ausweis eines fehlenden Zwecks.
- **Freigabe vs. Versand:** Was gefragt, freigegeben und tatsächlich
  gesendet wurde. Abbruch ausdrücklich als »nicht gesendet«.
- **Speicherung und Löschung:** Belegte lokale Speicherung von externer,
  unbekannter Aufbewahrung unterscheiden. »Löschung angefragt« nie als
  »Löschung bestätigt« darstellen.

Vorhandene Quellen: [Menü](https://github.com/Late-bloomer420/miTch/blob/70a1a10fb73388d94c7be69a017ac2af5f5c50a2/src/apps/wallet-pwa/src/App.tsx#L1498-L1506),
[Trace und Diagnose](https://github.com/Late-bloomer420/miTch/blob/70a1a10fb73388d94c7be69a017ac2af5f5c50a2/src/apps/wallet-pwa/src/App.tsx#L2317-L2357),
[Sovereignty Center](https://github.com/Late-bloomer420/miTch/blob/70a1a10fb73388d94c7be69a017ac2af5f5c50a2/src/apps/wallet-pwa/src/components/SovereigntyCenter.tsx)
und [DataFlowPanel](https://github.com/Late-bloomer420/miTch/blob/70a1a10fb73388d94c7be69a017ac2af5f5c50a2/src/apps/wallet-pwa/src/components/DataFlowPanel.tsx).
Die beiden Ansichten bleiben getrennt: Der **Händlerbeleg** bestätigt
die Prüfung; Trace erklärt, was die **Wallet** beobachtet hat. Keiner
der beiden belegt externe Löschung.

Produktgrenze: Die Vorschau setzt beim Händlerentscheid für einen
Warenkorb an. Sie baut keine Aussteller- oder Wallet-Funktion nach.
Als nächstes die eine Übergabe mit einem Händler oder Integrator
gegen dessen vorhandenen Checkout prüfen, bevor weitere Funktionen
oder eine dauerhafte Belegablage hinzukommen.
