import { useEffect, useState } from 'react';
import {
  collectVisibleSignals,
  POTENTIAL_SIGNALS,
  UNKNOWN_SIGNALS,
  type SignalEnv,
  type VisibleSignal,
} from '../utils/visible-signals';

/** Legacy flag from before the first-start choice: '1' means the person hid the panel. */
export const VISIBILITY_DISMISSED_KEY = 'askmi.visibilityPanelDismissed';
/** The person's answer to the first-start question: 'shown' or 'hidden'. Absent = not asked yet. */
export const VISIBILITY_CHOICE_KEY = 'askmi.visibilityPanelChoice';

type Choice = 'unset' | 'shown' | 'hidden';

// Storage can be blocked (private mode); the panel must still work.
function readChoice(): Choice {
  try {
    const choice = localStorage.getItem(VISIBILITY_CHOICE_KEY);
    if (choice === 'shown' || choice === 'hidden') return choice;
    return localStorage.getItem(VISIBILITY_DISMISSED_KEY) === '1' ? 'hidden' : 'unset';
  } catch {
    return 'unset';
  }
}

function saveChoice(choice: 'shown' | 'hidden'): void {
  try {
    localStorage.setItem(VISIBILITY_CHOICE_KEY, choice);
  } catch {
    // ignore: the question simply comes again next time
  }
}

function browserEnv(): SignalEnv {
  return {
    navigator: window.navigator as unknown as SignalEnv['navigator'],
    screen: window.screen,
    devicePixelRatio: window.devicePixelRatio,
    matchMedia: window.matchMedia?.bind(window),
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  };
}

function SignalList({ title, signals }: { title: string; signals: readonly VisibleSignal[] }) {
  return (
    <section>
      <h3>{title}</h3>
      <dl>
        {signals.map((s) => (
          <div key={s.id} className="visibility-panel__item">
            <dt>{s.label}</dt>
            {s.layer === 'observed' && (
              <dd className="visibility-panel__value">
                {s.full ? (
                  <>
                    {s.short}
                    <details>
                      <summary>show full</summary>
                      {s.full}
                    </details>
                  </>
                ) : (
                  s.value
                )}
              </dd>
            )}
            <dd>
              {s.reveals}
              {s.sensitive && <strong> Sensitive.</strong>}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/**
 * Values live only in this component's state and are dropped on close or unmount.
 * On the start screens it first asks whether to show itself at all, and reads nothing until
 * the person opens it. `permanent` is the Settings entry: no question, no Hide.
 */
export function VisibilityPanel({ permanent = false }: { permanent?: boolean }) {
  const [choice, setChoice] = useState<Choice>(() => (permanent ? 'shown' : readChoice()));
  const [open, setOpen] = useState(false);
  const [observed, setObserved] = useState<VisibleSignal[] | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void collectVisibleSignals(browserEnv()).then((signals) => {
      if (!cancelled) setObserved(signals);
    });
    return () => {
      cancelled = true;
      setObserved(null);
    };
  }, [open]);

  if (choice === 'hidden') return null;

  const answer = (next: 'shown' | 'hidden') => {
    saveChoice(next);
    setChoice(next);
  };

  if (choice === 'unset') {
    return (
      <div className="visibility-panel" role="group" aria-label="Show what websites can see?">
        <p className="visibility-panel__ask">
          AskMI can show you what any website can already read about this browser. Nothing is read
          until you open it, and it stays available in Settings. Show it on the start screens?
        </p>
        <button type="button" className="visibility-panel__choice" onClick={() => answer('shown')}>
          Yes, show it
        </button>
        <button type="button" className="visibility-panel__choice" onClick={() => answer('hidden')}>
          No thanks
        </button>
      </div>
    );
  }

  return (
    <div className="visibility-panel">
      <button
        type="button"
        className="visibility-panel__toggle"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        {open ? '▾' : '▸'} What websites can already see about this browser
      </button>
      {!permanent && (
        <button type="button" className="visibility-panel__hide" onClick={() => answer('hidden')}>
          Hide
        </button>
      )}
      {open && !observed && (
        <p className="visibility-panel__body" role="status">
          Reading what this browser reports…
        </p>
      )}
      {open && observed && (
        <div className="visibility-panel__body">
          <p>This page read these values just now to show them to you. It keeps none of them.</p>
          <SignalList title="Read just now, without asking you" signals={observed} />
          <SignalList
            title="A website could also get (not read here)"
            signals={POTENTIAL_SIGNALS}
          />
          <SignalList title="Cannot be seen from a browser" signals={UNKNOWN_SIGNALS} />
          <p>
            AskMI can&apos;t change what websites see about your browser. What it can do is help you
            answer a site that asks who you are: where the site only needs a fact about you, with a
            proof instead of your data.
          </p>
        </div>
      )}
    </div>
  );
}
