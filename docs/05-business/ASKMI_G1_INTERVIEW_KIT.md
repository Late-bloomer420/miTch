# AskMI G1 discovery interview kit

**Status:** Interview baseline for G1  
**Gate date:** 11 October 2026  
**Gate targets:** 20 completed interviews; at least 8 problem confirmations; at least 3 interviews that identify a budget owner, procurement trigger, or deadline  
**Roadmap:** [#142](https://github.com/Late-bloomer420/miTch/issues/142)  
**GTM tracker:** [#143](https://github.com/Late-bloomer420/miTch/issues/143)  
**Revision 2026-11-23:** added hypothesis variant B, module D and concept test B for [#338](https://github.com/Late-bloomer420/miTch/issues/338). Gate targets and counting rules are unchanged.
**Pilot decision (2026-12-11):** [#380 — age-restricted commerce (DACH) replaces hotel as primary pilot](https://github.com/Late-bloomer420/miTch/issues/380)
**G-ARC gate (#380):** 5 completed interviews with age-restricted commerce operators, held from 22 December 2026; at least 2 problem confirmations that come with a budget owner, procurement trigger or deadline. Pass: build the verifier API (askmi-dev/vericred#66) with age-restricted commerce as the first vertical. Miss: evaluate carsharing/mDL, the next-ranked branch in the market matrix. G-ARC is counted with the rules in section 10 and reported separately in section 11; the G1 targets above are unchanged.
**Revision 2026-12-12:** added the G-ARC gate, the selection basis (section 1.1), counter-evidence questions for age-restricted commerce (module A, questions 8–10), a per-check price question for operators (question 15), concept test A and the G-ARC report block.

> This kit tests a market hypothesis. It does not claim certification, compliance, production readiness, customers, revenue, or European Commission endorsement.

## 1. Hypothesis under test

AskMI may create value as an independent EUDI request-governance and evidence layer for relying parties and integrators. The first workflow is age-restricted commerce in DACH: proving the legal purchase age at checkout and at the door (alcohol, tobacco, e-cigarettes), purpose-bound and data-minimised. The previous hotel pre-arrival/check-in hypothesis is de-prioritised to a contrast cohort (see #380).

The interview must test whether an organisation has a concrete problem in deciding, approving, changing, and proving:

1. which business purpose justifies a wallet request;
2. which minimum claims are permitted for that purpose;
3. which policy, trust source, registration scope, and software revision produced a decision;
4. what happens when a rulebook, credential schema, wallet, or connector changes; and
5. whether review evidence can be retained without retaining complete credential payloads.

### 1.1 Why this workflow: selection basis

The pilot branch was chosen from a verifier market matrix of 13 branches, scored on obligation density, willingness to pay, check volume, market size, EUDI fit, solo-founder sales speed and scalability (#380). Recorded scores: age-restricted commerce 4.25/5, carsharing/mDL 3.60 (fallback if G-ARC misses), hotel 3.00 (contrast cohort).

The full matrix is not yet in this repository; adding it as a dated record is tracked in [#389](https://github.com/Late-bloomer420/miTch/issues/389). Until then, treat the scores as the owner's estimates, not as evidence. The interviews test them: willingness to pay, check volume and sales speed are the scores most exposed to interview evidence.

The strongest known counter-evidence to test (from the #326 baseline, `docs/qa/AGE_VERIFIER_BASELINE_COMPARISON_2026-11-23.md`):

- The EU age verification solution gives a yes/no over-18 proof with no stated fee to the relying party. It does not state an over-16 proof, which German beer and wine sales need.
- Commercial age checks are already cheap: published prices start around USD 0.10 per check (age estimation), so per-check price alone is not an advantage.
- Delivery services may already cover the door check (driver ID check, age-verified parcel services).
- miTch cannot yet verify the EU age credential format (`eu.europa.ec.av.1` mdoc, #97).

### Hypothesis variant B: registration scope before sending (#338)

Relying parties must hold a registration certificate that lists their intended use and the credentials and claims they may request (Implementing Regulation (EU) 2025/848, amended by 2026/1730). The wallet checks a request against that certificate and warns the user when it goes beyond it. Nothing on the relying-party side checks the request **before** it is sent. The test question: does a relying party, intermediary or registrar have a concrete problem with (a) keeping requests within the registered scope as products, schemas and certificates change, and (b) proving afterwards why a request was allowed?

Variant B is tested inside the same interviews and counted under the same rules. It is not a separate programme. Record whether module D was used, so its evidence can be reported separately.

Do not lead with a wallet product, zero-knowledge claims, a feature tour, or a sales pitch. Ask about the interviewee's current workflow before describing AskMI.

## 2. Evidence and privacy rules

- Keep names, contact details, company-confidential notes, recordings, and contracts outside the public repository.
- Assign each interview an anonymised ID such as `G1-ARC-01` (age-restricted commerce), `G1-HOSP-01` (hospitality contrast), `G1-INT-01`, or `G1-ID-01`.
- Store only aggregate counts and approved anonymised findings in GitHub.
- **Never commit completed or partially completed scorecards (section 9), raw notes, or transcripts to this repository, in any branch, pull request, issue, or comment.** A scorecard is private working material even when it uses an anonymised ID.
- Treat field combinations as identifying. Role + organisation type + country/market + concrete workflow can identify a person or organisation even without a name, especially in small markets or niche roles.
- Keep private interview material outside this repository's working tree (for example, an access-controlled drive or encrypted notes store). The `.gitignore` safety net in section 9 is a fallback, not the primary control.
- If personal or confidential data is committed by mistake, do not push. If it was already pushed, treat it as a data incident: notify the project owner, remove it from history, and do not rely on a follow-up deletion commit.
- Obtain permission before recording. A completed interview does not require a recording.
- Record what the interviewee said. Mark interviewer inference separately.
- Count one completed interview once. Multiple signals from one interview still count as one buyer/procurement-signal interview.
- Report the number of unique organisations separately.

## 3. Who to interview

Use the S01 cohort as the minimum mix:

| Cohort | Target roles | Planned count |
|---|---|---:|
| Age-restricted commerce operator | Online shop lead, delivery operations, compliance, IT, procurement (alcohol, tobacco, e-cigarettes) | 4+ |
| Hospitality/service operator (contrast cohort) | Hotel operations, digital guest journey — tests the de-prioritisation of the hotel pilot (#380) | 2-3 |
| Integrator/service platform | CTO, identity/IAM lead, solution architect, delivery lead | 3+ |
| Identity/privacy/security owner | EUDI product owner, IAM lead, privacy engineering, security architecture | 3+ |
| Second cohort | Fill evidence gaps while preserving role diversity | 10 |
| — of which, for variant B | Wallet intermediary or connector provider, registration/access-certificate provider, national registrar or supervisor, compliance lead at a regulated relying party (bank, telco, health, transport) | 3+ |

Avoid filling the sample with people who share the same organisation, role, or relationship to the project.

## 4. Standard introduction

### German

> Danke, dass Sie sich Zeit nehmen. Ich untersuche, wie Unternehmen digitale Identitätsnachweise und EUDI-Wallet-Anfragen vorbereiten, freigeben und nachweisen. Mich interessieren Ihre heutigen Abläufe, Probleme und Entscheidungen.  
>   
> Das ist ein Forschungsinterview, keine Produktdemo. Ich werde keine vertraulichen Kunden-, Mitarbeiter- oder Gästedaten in einem öffentlichen Repository speichern. Darf ich anonymisierte Erkenntnisse und aggregierte Zählwerte verwenden?  
>   
> Optional: Darf ich das Gespräch nur für meine privaten Notizen aufzeichnen? Ein Nein ist völlig in Ordnung.

### English

> Thank you for making the time. I am researching how organisations prepare, approve, and evidence digital-identity and EUDI wallet requests. I want to understand your current workflow, problems, and decisions.  
>   
> This is a research interview, not a product demo. I will not place confidential customer, employee, or guest information in a public repository. May I use anonymised findings and aggregate counts?  
>   
> Optional: May I record this conversation only for my private notes? Saying no is completely fine.

## 5. Core 30-minute interview

Ask these questions in order. Use the prompts only when the answer needs clarification.

### A. Role and real workflow — 5 minutes

1. **What is your role in digital identity, guest/customer onboarding, privacy, security, or procurement?**
   - Which decisions do you personally make?
   - Who else must approve them?

2. **Tell me about the most recent real workflow where your organisation requested, checked, or planned to use identity information.**
   - What triggered it?
   - Which user journey was involved?
   - Which systems and teams participated?

3. **What information or claims did you request, and how did you decide what was necessary?**
   - Was the business purpose written down?
   - Who challenged excessive data?

### B. Problem and consequence — 8 minutes

4. **Where does that workflow become slow, uncertain, risky, or difficult to prove?**
   - Ask for a concrete incident or decision.
   - Do not count general concern without an example.

5. **What happens when a rule, wallet, credential schema, connector, or internal requirement changes?**
   - How do you detect the change?
   - Who decides whether the request remains acceptable?
   - How do you test the decision?

6. **If the current process fails, what is the consequence?**
   - Delay, manual work, legal/privacy review, security risk, lost conversion, failed audit, blocked launch, or another measurable effect?
   - How often does this occur?

7. **How serious is this compared with your other priorities? Why?**
   - What makes it urgent now?
   - What would make it remain unsolved?

### C. Current solution and alternatives — 5 minutes

8. **How do you handle this today?**
   - Internal policy/configuration, spreadsheets, tickets, legal review, verifier tooling, integrator, or manual checks?
   - Who maintains it?

9. **What works well in the current approach, and what is missing?**

10. **Have you tried or considered another solution?**
    - Build internally?
    - Use official/open-source verifier components?
    - Buy from an IAM or integration provider?
    - Accept the current risk?

### D. Buyer, procurement, timing, and price — 7 minutes

11. **Who owns the business outcome and who controls the budget for solving this?**
    - Capture a role or function. Do not publish a person's name.

12. **What event would start procurement or approve an external engagement?**
    - Regulation, customer demand, audit finding, launch milestone, incident, integration project, or budget cycle?

13. **Is there a date by which the organisation must make progress or a decision? What drives that date?**

14. **How would a four-to-six-week readiness engagement be bought?**
    - Expected approvers, vendor requirements, security/privacy review, purchasing route, and typical lead time?

15. **For one bounded journey, what would make a €12,000–€25,000 readiness engagement credible or impossible?**
    - For an early design partner, test the €7,500–€12,000 range only in exchange for agreed evidence or case-study value.
    - Ask for reasoning; do not negotiate during discovery.
    - **Age-restricted commerce operators:** skip the readiness-engagement price. Ask instead what they pay per check or per month today, and at what per-check price a wallet-based check would be worth testing. Record the answer for #374; do not quote a price.

### E. Outcome and referral — 5 minutes

16. **What deliverable would help your organisation make a real decision?**
    - Purpose/claim map, policy configuration, test flow, evidence pack, gap register, pilot conditions, or another result?

17. **How would you measure success after four to six weeks?**

18. **Who has a different view of this problem and should be interviewed next?**

19. **What should I have asked but did not?**

## 6. Role-specific modules

Use one module after question 10. Do not ask every module in the same interview.

### A. Age-restricted commerce operator (online shop, delivery platform, wholesaler)

#### German

1. Bitte führen Sie mich durch den heutigen Ablauf von der Bestellung bis zur Übergabe an der Tür. An welchen Schritten wird das Alter geprüft?
2. Welche Altersprüfung nutzen Sie heute (AV-Dienstleister, Ausweiskontrolle durch das Lieferpersonal, Selbstauskunft, Postident)? Was kostet das pro Prüfung oder pro Monat?
3. Wie dokumentieren Sie die Prüfung und die Abgabe? Wie lange bewahren Sie den Nachweis auf, und wer kann ihn bei einer Kontrolle vorlegen?
4. Wo entstehen Fehler, Beschwerden, Fehlabgaben, Abbrüche oder wiederholte Prüfungen?
5. Wer haftet bei einer Abgabe an Minderjährige, und was war der teuerste oder unangenehmste Vorfall?
6. Wer entscheidet über die AV-Lösung und über das Budget dafür? Gibt es einen Auslöser (Kontrolle, Verband, Versicherung, Plattform-Vorgabe)?
7. Welcher einzelne Prüfschritt (Tür oder Checkout) wäre klein genug für einen Test?
8. Müssen Sie zwischen 16 und 18 unterscheiden (zum Beispiel Bier und Wein gegenüber Spirituosen)? Wie lösen Sie das heute?
9. Wenn Kundinnen und Kunden einen kostenlosen staatlichen Altersnachweis aus einer Handy-Wallet zeigen könnten (EU-Altersverifikations-App, nationale EUDI-Wallet): Was bräuchten Sie dann noch, das dieser Nachweis nicht liefert?
10. Wenn Ihr Lieferpartner das Alter an der Tür bereits prüft: Was bleibt für Sie zu lösen, und wer haftet, wenn diese Prüfung versagt?

#### English

1. Walk me through the current journey from order to handover at the door. At which steps is age checked?
2. Which age verification do you use today (AV vendor, driver ID check, self-declaration, Postident)? What does it cost per check or per month?
3. How do you document the check and the handover? How long do you retain the proof, and who can present it during an inspection?
4. Where do errors, complaints, failed handovers, abandonment, or repeated checks occur?
5. Who is liable for a handover to a minor, and what was the most expensive or unpleasant incident?
6. Who decides on the AV solution and its budget? Is there a trigger (inspection, association, insurer, platform requirement)?
7. Which single check step (door or checkout) would be small enough to test?
8. Do you need to tell over-16 from over-18 (for example beer and wine versus spirits)? How do you handle that today?
9. If customers could show a free, state-issued age proof from a phone wallet (EU age verification app, national EUDI wallet), what would you still need that it does not give you?
10. If your delivery partner already checks age at the door, what is left for you to solve, and who is liable if that check fails?

### B. Integrator or service platform

#### German

1. Wie übersetzen Sie heute Kundenanforderungen in Wallet-Anfragen, Claims und Vertrauensregeln?
2. Welche Teile sind je Kunde oder Land unterschiedlich?
3. Wie vermeiden Sie, dass Connector- oder Schemaänderungen unbemerkt die Anfrage verändern?
4. Welche Nachweise verlangen Kunden vor Abnahme oder Produktivsetzung?
5. Welche Arbeit würden Sie selbst behalten und welche externe Governance- oder Evidence-Komponente wäre sinnvoll?
6. Wodurch würde eine neue Komponente Integrationskosten senken oder erhöhen?
7. Welche Support- und Haftungsfragen blockieren eine Beschaffung?

#### English

1. How do you translate customer requirements into wallet requests, claims, and trust rules today?
2. Which parts vary by customer or country?
3. How do you prevent connector or schema changes from silently changing a request?
4. What evidence do customers require before acceptance or production use?
5. Which work would you retain, and where could an external governance or evidence component help?
6. What would make a new component reduce or increase integration cost?
7. Which support and liability questions would block procurement?

### C. Identity, privacy, security, or EUDI owner

#### German

1. Wie werden Zweck, Datenminimierung, Vertrauensquelle und Registrierung heute freigegeben?
2. Welche Artefakte benötigen Datenschutz, Sicherheit, Revision und Produktverantwortliche?
3. Wie wird eine Entscheidung an die konkrete Policy- und Softwareversion gebunden?
4. Was muss bei Änderungen erneut geprüft werden?
5. Welche Daten dürfen in einem Evidence Record auf keinen Fall enthalten sein?
6. Welche Fehler müssen standardmäßig zu einer Ablehnung führen?
7. Welche Aussage dürfte ein Anbieter ohne unabhängige Prüfung keinesfalls machen?

#### English

1. How are purpose, data minimisation, trust source, and registration approved today?
2. Which artifacts do privacy, security, audit, and product owners require?
3. How is a decision tied to the exact policy and software revision?
4. What must be reviewed again after a change?
5. Which data must never appear in an evidence record?
6. Which failures must result in denial by default?
7. Which claim must a supplier avoid without independent assessment?

### D. Relying-party registration and request scope (variant B, #338)

Use with intermediaries, certificate providers, registrars or regulated relying parties. Ask about their current preparation first. Do not describe a solution before question 6.

#### German

1. Wie bereiten Sie die Registrierung als Relying Party vor, oder wie unterstützen Sie Kunden dabei? Wer legt fest, welche Zwecke und Claims eingetragen werden?
2. Wie stellen Sie sicher, dass eine konkrete Wallet-Anfrage im registrierten Umfang bleibt? Wer prüft das, und wann?
3. Was passiert heute, wenn sich ein Produkt, ein Credential-Schema oder das Registrierungszertifikat ändert? Woran merken Sie, dass eine Anfrage nicht mehr passt?
4. Was wäre die Folge, wenn Nutzer bei Ihrer Anfrage eine Wallet-Warnung sehen, weil sie über die Registrierung hinausgeht? Ist das schon vorgekommen oder getestet worden?
5. Welchen Nachweis verlangen Datenschutz, Revision oder Aufsicht dafür, warum eine Anfrage zulässig war? Wie erbringen Sie ihn heute?
6. Bis wann müssen Sie registriert sein oder Wallets akzeptieren, und was treibt diesen Termin?
7. Wer würde eine Prüfung der Anfrage vor dem Senden bezahlen: die Relying Party, der Intermediär, oder niemand, weil die Wallet ohnehin warnt?

#### English

1. How do you prepare relying-party registration, or support customers with it? Who decides which purposes and claims go into it?
2. How do you make sure a specific wallet request stays within the registered scope? Who checks that, and when?
3. What happens today when a product, a credential schema or the registration certificate changes? How do you notice that a request no longer fits?
4. What would it cost you if users saw a wallet warning because your request goes beyond the registration? Has that happened or been tested?
5. What evidence do privacy, audit or supervisors require for why a request was allowed? How do you provide it today?
6. By when must you be registered or accept wallets, and what drives that date?
7. Who would pay for checking a request before it is sent: the relying party, the intermediary, or nobody, because the wallet warns anyway?

Disconfirming answers to record explicitly:
- the intermediary or certificate provider already checks requests;
- a wallet warning is acceptable or never happens in practice;
- registration scope is set once and never changes;
- no one asks for evidence beyond the certificate itself.
- the receipt is seen as too expensive, or the registrar or supervisor does not want to own software assurance (expected tensions named in arXiv 2609.26220, §8).

## 7. Short 15-minute version

Use this only when 30 minutes is unavailable. It can count as a completed interview if every required evidence field receives a clear answer.

### German

1. Erzählen Sie mir vom letzten konkreten Identitäts- oder Wallet-Workflow, an dem Sie gearbeitet haben.
2. Wo entstand ein echtes Problem, und welche Folge hatte es?
3. Wie lösen Sie das heute, und was fehlt?
4. Wer verantwortet das Ergebnis und das Budget?
5. Welches Ereignis oder welcher Termin würde eine Beschaffung auslösen?
6. Was müsste eine vier- bis sechswöchige Readiness-Leistung liefern, damit sie kaufbar wäre?
7. Wer sollte dazu noch befragt werden?

### English

1. Tell me about the last concrete identity or wallet workflow you worked on.
2. Where did a real problem occur, and what was the consequence?
3. How do you solve it today, and what is missing?
4. Who owns the outcome and the budget?
5. Which event or deadline would trigger procurement?
6. What would a four-to-six-week readiness engagement need to deliver to be purchasable?
7. Who else should be interviewed?

## 8. Neutral concept test

Use only after the current workflow, problem, alternatives, buyer, and timing have been discussed.

### German

> Ich teste folgende Arbeitshypothese: Eine unabhängige Schicht prüft Wallet-Anfragen gegen freigegebene Zwecke und minimale Claims und erzeugt einen datensparsamen Nachweis über Policy, Trust-Entscheidung, Ergebnis und Softwareversion. Für einen klar abgegrenzten Anwendungsfall würde eine Readiness-Leistung den Datenfluss abbilden, notwendige und übermäßige Claims identifizieren, eine Policy und einen Testablauf konfigurieren und ein Evidence Pack mit Gap-Register und Pilotbedingungen liefern.  
>   
> Welcher Teil wäre für Ihre Organisation nützlich, welcher unnötig und welcher unklar?

Follow with:

1. What would you use instead?
2. What evidence would you need before trusting the result?
3. What would stop you from buying or testing it?
4. Who would have to approve the next conversation?

### English

> I am testing this working hypothesis: an independent layer evaluates wallet requests against approved purposes and minimum claims and produces a data-minimised record of the policy, trust decision, outcome, and software revision. For one bounded use case, a readiness engagement would map the data flow, identify necessary and excessive claims, configure a policy and test flow, and deliver an evidence pack with a gap register and pilot conditions.  
>   
> Which part would be useful to your organisation, which part unnecessary, and which part unclear?

Use the same four follow-up questions above.

### Concept test A: age check at the door (age-restricted commerce, after module A)

#### German

> Ich teste folgende Arbeitshypothese: Bei der Übergabe zeigt die Kundin oder der Kunde mit der Handy-Wallet nur „über 16" oder „über 18", ohne Geburtsdatum und ohne Ausweiskopie. Das Lieferpersonal scannt einen QR-Code, sieht Ja oder Nein, und Sie erhalten einen Nachweis, dass und wie geprüft wurde, ohne personenbezogene Daten zu speichern.  
>   
> Welcher Teil wäre für Sie nützlich, welcher unnötig und welcher unklar?

#### English

> I am testing this working hypothesis: at handover, the customer uses a phone wallet to show only "over 16" or "over 18", with no date of birth and no ID copy. The driver scans a QR code and sees yes or no, and you receive a record that the check happened and how, without storing personal data.  
>   
> Which part would be useful to you, which part unnecessary, and which part unclear?

Use the same four follow-up questions, plus: what happens at the door when the customer has no wallet?

### Concept test B: registration scope (only after module D)

#### German

> Ich teste eine zweite Arbeitshypothese: Bevor eine Relying Party eine Wallet-Anfrage sendet, prüft eine Komponente sie gegen das eigene Registrierungszertifikat, also gegen Zweck, Credentials und Claims. Sie blockiert Anfragen außerhalb des registrierten Umfangs und erzeugt einen datensparsamen Nachweis, warum eine Anfrage zulässig war. Das soll Wallet-Warnungen vermeiden und die Prüfung nach Änderungen beschleunigen.  
>   
> Welcher Teil wäre nützlich, welcher unnötig und welcher unklar?

#### English

> I am testing a second working hypothesis: before a relying party sends a wallet request, a component checks it against the party's own registration certificate (purpose, credentials and claims). It blocks requests outside the registered scope and produces a data-minimised record of why a request was allowed. The aim is to avoid wallet warnings and to speed up review after changes.  
>   
> Which part would be useful, which part unnecessary, and which part unclear?

Use the same four follow-up questions.

## 9. Interview scorecard

> [!WARNING]
> **Do not commit completed scorecards to this repository. Store them privately.**
> This table is a blank template only. Copy it to a private location *outside* this repository before filling it in. Never paste a filled scorecard, or any part of one, into a file, pull request, issue, commit message, or comment here. Only the anonymised aggregate report (section 11) belongs in GitHub.

Complete this immediately after the interview, in your private copy.

**Safer workflow**

1. Copy the blank template into a private store outside the repository clone (preferred).
2. If you must keep working files inside the clone, use only the git-ignored locations `docs/05-business/g1-private/` or files named `*.g1-private.md`. Run `git status` before every commit and confirm no such file appears. Never use `git add -f` on them.
3. Fill fields with the coarsest description that still supports the counting rules: a role function rather than a job title, a broad organisation category rather than a size or niche descriptor, and a region rather than a city where the market is small.
4. Use an opaque key for **Private evidence reference** (for example `NOTE-2026-017`). Do not enter file paths, URLs, recording names, calendar entries, email subjects, or anything containing a person or organisation name.
5. Transfer only counts and approved anonymised findings into the section 11 report.

| Field | Entry |
|---|---|
| Interview ID | |
| Date | |
| Cohort | Age-restricted commerce / Integrator / Identity-Privacy-Security / Hospitality-contrast / Other |
| Participant role | |
| Organisation type | |
| Country/market | |
| Concrete workflow | |
| Current solution | |
| Problem described | |
| Consequence | |
| Frequency/severity | |
| Problem confirmation | Yes / No / Unclear |
| Confirmation rationale | |
| Economic buyer role | |
| Technical champion role | |
| Budget owner identified | Yes / No |
| Procurement trigger identified | Yes / No |
| Deadline identified | Yes / No |
| Qualifying buyer signal | Yes / No |
| Procurement path | |
| Readiness Sprint price reaction | Credible / Too high / Too low / No budget / Unclear |
| Current age-check cost (age-restricted commerce) | Per check / per month / none / not asked |
| Counts toward G-ARC | Yes / No |
| Required deliverable | |
| Success measure | |
| Alternatives | |
| Objections | |
| Referral role | |
| Module D / variant B used | Yes / No |
| Variant B problem confirmation | Yes / No / Unclear / Not asked |
| Private evidence reference | |
| Interviewer inference | |
| Follow-up action | |

## 10. Counting rules

### Completed interview

Count when all of these exist:

- anonymised interview ID and date;
- participant role and cohort;
- one concrete workflow;
- current solution or explicit absence of one;
- problem and consequence;
- buyer/budget/trigger/deadline questions asked;
- private evidence reference.

Do not count invitations, scheduled calls, surveys without equivalent answers, networking conversations without the required fields, or repeated sessions with the same person about the same evidence as separate interviews.

### Problem confirmation

Mark **Yes** only when the interviewee provides:

1. a concrete problem in the relevant workflow;
2. a current workaround or explicit inability to handle it; and
3. a consequence such as delay, cost, manual work, risk, failed review, blocked launch, or lost conversion.

Mark **Unclear** when the concern is hypothetical, lacks a consequence, or comes mainly from the interviewer. Unclear does not count toward the threshold.

### Qualifying buyer/procurement signal

Mark **Yes** when the interview identifies at least one of:

- a specific budget-owning role or function;
- a concrete procurement trigger; or
- a decision or delivery deadline with a stated cause.

Praise, general interest, a request for updates, willingness to view a demo, or an unsigned expression of interest does not qualify.

## 11. G1 aggregate report template

Publish only anonymised counts and approved findings.

```markdown
## G1 buyer-gate decision — YYYY-MM-DD

### Counts

- Completed interviews: X / 20
- Unique organisations: X
- Problem confirmations: X / 8
- Buyer/procurement/deadline signals: X / 3

### Cohort mix

| Cohort | Interviews | Confirmations | Buyer signals |
|---|---:|---:|---:|
| Age-restricted commerce operators | | | |
| Hospitality (contrast) | | | |
| Integrators/service platforms | | | |
| Identity/privacy/security owners | | | |
| Other | | | |

### Repeated evidence

- Confirmed problem:
- Current workaround:
- Consequence:
- Economic buyer:
- Technical champion:
- Procurement trigger/deadline:
- Selected age-restricted commerce workflow:
- Price/procurement finding:
- Variant B (#338), from interviews with module D only — confirmations / buyer signals / strongest contrary evidence:
- Strongest contrary evidence:

### G-ARC (age-restricted commerce, #380)

- Completed operator interviews since 22 Dec 2026: X / 5
- Problem confirmations with a budget owner, trigger or deadline: X / 2
- Current age-check cost reported (range only): 
- Counter-evidence: free EU/state wallet proof sufficient / delivery partner already checks / over-16 not needed / other:
- [ ] PASS — build the verifier API (askmi-dev/vericred#66) with age-restricted commerce as the first vertical.
- [ ] MISS — evaluate carsharing/mDL as the fallback (market matrix, #389).

### Decision

- [ ] PASS — all three G1 thresholds have qualifying evidence.
- [ ] MISS — at least one threshold lacks qualifying evidence.

If missed: pause broad product expansion and revise the buyer, workflow, or category hypothesis.

### Evidence handling

Private notes remain outside the public repository. Public entries contain anonymised counts and approved findings only.
```

## 12. Interviewer checklist

### Before

- [ ] Select cohort and role-specific module.
- [ ] Assign anonymised interview ID.
- [ ] Prepare private notes location.
- [ ] Keep product material closed during the problem section.
- [ ] Confirm 15- or 30-minute format.

### During

- [ ] Ask for consent to use anonymised findings.
- [ ] Ask permission separately before recording.
- [ ] Get one recent concrete workflow.
- [ ] Ask for problem, workaround, and consequence.
- [ ] Ask budget owner, procurement trigger, and deadline separately.
- [ ] Test price without discounting to zero.
- [ ] Run the concept test only after discovery questions.
- [ ] Ask for contrary evidence and a referral.

### After

- [ ] Complete the scorecard immediately, in a private copy outside the repository.
- [ ] Run `git status` and confirm no scorecard, notes, or recording is staged or untracked in the clone.
- [ ] Separate quotes/observations from interviewer inference.
- [ ] Apply the counting rules.
- [ ] Store personal and confidential data privately.
- [ ] Update only anonymised aggregate counts in GitHub.
