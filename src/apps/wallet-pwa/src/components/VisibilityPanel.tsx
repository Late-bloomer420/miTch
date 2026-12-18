import { useEffect, useState } from 'react';
import {
  collectVisibleSignals,
  POTENTIAL_SIGNALS,
  UNKNOWN_SIGNALS,
  type SignalEnv,
  type VisibleSignal,
} from '../utils/visible-signals';

export const VISIBILITY_DISMISSED_KEY = 'askmi.visibilityPanelDismissed';

// Storage can be blocked (private mode); the panel must still work.
function isDismissed(): boolean {
  try {
    return localStorage.getItem(VISIBILITY_DISMISSED_KEY) === '1';
  } catch {
    return false;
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
                    {s.value.replace(s.full, '').replace(/ · $/, '')}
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
 * `permanent` is the Settings entry: it ignores the dismissed flag and has no Hide.
 */
export function VisibilityPanel({ permanent = false }: { permanent?: boolean }) {
  const [dismissed, setDismissed] = useState(() => !permanent && isDismissed());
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

  if (dismissed) return null;

  const hide = () => {
    try {
      localStorage.setItem(VISIBILITY_DISMISSED_KEY, '1');
    } catch {
      // ignore: the panel simply shows again next time
    }
    setDismissed(true);
  };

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
        <button type="button" className="visibility-panel__hide" onClick={hide}>
          Hide
        </button>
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
