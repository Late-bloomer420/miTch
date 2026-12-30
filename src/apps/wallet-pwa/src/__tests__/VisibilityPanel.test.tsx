import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  VisibilityPanel,
  VISIBILITY_CHOICE_KEY,
  VISIBILITY_DISMISSED_KEY,
} from '../components/VisibilityPanel';

const TOGGLE = /what websites can already see/i;

describe('VisibilityPanel', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  // Most tests start from someone who already said yes to the first-start question.
  const saidYes = () => localStorage.setItem(VISIBILITY_CHOICE_KEY, 'shown');

  describe('first start', () => {
    it('asks before showing anything and reads nothing', () => {
      const tz = vi.spyOn(Intl, 'DateTimeFormat');
      render(<VisibilityPanel />);
      expect(screen.getByText(/show it on the start screens/i)).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
      expect(tz).not.toHaveBeenCalled();
      expect(localStorage.length).toBe(0);
    });

    it('offers yes and no as equal buttons', () => {
      render(<VisibilityPanel />);
      const yes = screen.getByRole('button', { name: 'Yes, show it' });
      const no = screen.getByRole('button', { name: 'No thanks' });
      expect(yes.className).toBe(no.className);
    });

    it('shows the panel after yes and remembers it', () => {
      const first = render(<VisibilityPanel />);
      fireEvent.click(screen.getByRole('button', { name: 'Yes, show it' }));
      expect(screen.getByRole('button', { name: TOGGLE })).toBeInTheDocument();
      expect(localStorage.getItem(VISIBILITY_CHOICE_KEY)).toBe('shown');
      first.unmount();
      render(<VisibilityPanel />);
      expect(screen.queryByText(/show it on the start screens/i)).toBeNull();
      expect(screen.getByRole('button', { name: TOGGLE })).toBeInTheDocument();
    });

    it('removes the panel after no and does not ask again', () => {
      const first = render(<VisibilityPanel />);
      fireEvent.click(screen.getByRole('button', { name: 'No thanks' }));
      expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
      expect(localStorage.getItem(VISIBILITY_CHOICE_KEY)).toBe('hidden');
      first.unmount();
      render(<VisibilityPanel />);
      expect(screen.queryByText(/show it on the start screens/i)).toBeNull();
      expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
    });

    it('does not ask again if the person hid the panel before the question existed', () => {
      localStorage.setItem(VISIBILITY_DISMISSED_KEY, '1');
      render(<VisibilityPanel />);
      expect(screen.queryByText(/show it on the start screens/i)).toBeNull();
      expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
    });

    it('never asks in Settings, even after no', () => {
      localStorage.setItem(VISIBILITY_CHOICE_KEY, 'hidden');
      render(<VisibilityPanel permanent />);
      expect(screen.queryByText(/show it on the start screens/i)).toBeNull();
      expect(screen.getByRole('button', { name: TOGGLE })).toBeInTheDocument();
    });
  });

  it('is collapsed by default and reads nothing until opened', () => {
    saidYes();
    const tz = vi.spyOn(Intl, 'DateTimeFormat');
    render(<VisibilityPanel />);
    expect(screen.getByRole('button', { name: TOGGLE })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('Time zone')).toBeNull();
    expect(tz).not.toHaveBeenCalled();
  });

  it('shows the three layers when opened and drops them when closed', async () => {
    saidYes();
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    await screen.findByText('Time zone');
    expect(screen.getByRole('heading', { name: /read just now/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /could also get/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /cannot be seen/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    expect(screen.queryByText('Time zone')).toBeNull();
  });

  it('does not claim that AskMI always replaces your data with a proof', async () => {
    saidYes();
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    await screen.findByText('Time zone');
    expect(screen.getByText(/where the site only needs a fact about you/i)).toBeInTheDocument();
    expect(screen.queryByText(/it changes what you have to hand over/i)).toBeNull();
  });

  it('keeps the full user-agent string behind a toggle', async () => {
    saidYes();
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    const summary = await screen.findByText('show full');
    expect(summary.closest('details')).not.toHaveAttribute('open');
  });

  it('makes no network call and persists nothing but the person’s choice (G1, G3)', async () => {
    saidYes();
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const xhr = vi.spyOn(XMLHttpRequest.prototype, 'open');
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    await screen.findByText('Time zone');
    expect(localStorage.length).toBe(1);
    fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull());
    expect(localStorage.length).toBe(1);
    expect(localStorage.getItem(VISIBILITY_CHOICE_KEY)).toBe('hidden');
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(xhr).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('stays hidden once dismissed, but remains available in Settings (G5)', () => {
    localStorage.setItem(VISIBILITY_CHOICE_KEY, 'hidden');
    const first = render(<VisibilityPanel />);
    expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
    first.unmount();
    render(<VisibilityPanel permanent />);
    expect(screen.getByRole('button', { name: TOGGLE })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Hide' })).toBeNull();
  });
});
