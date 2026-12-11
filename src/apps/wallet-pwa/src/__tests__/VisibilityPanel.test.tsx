import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { VisibilityPanel, VISIBILITY_DISMISSED_KEY } from '../components/VisibilityPanel';

const TOGGLE = /what websites can already see/i;

describe('VisibilityPanel', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it('is collapsed by default and reads nothing until opened', () => {
    const tz = vi.spyOn(Intl, 'DateTimeFormat');
    render(<VisibilityPanel />);
    expect(screen.getByRole('button', { name: TOGGLE })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('Time zone')).toBeNull();
    expect(tz).not.toHaveBeenCalled();
  });

  it('shows the three layers when opened and drops them when closed', async () => {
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
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    await screen.findByText('Time zone');
    expect(screen.getByText(/where the site only needs a fact about you/i)).toBeInTheDocument();
    expect(screen.queryByText(/it changes what you have to hand over/i)).toBeNull();
  });

  it('keeps the full user-agent string behind a toggle', async () => {
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    const summary = await screen.findByText('show full');
    expect(summary.closest('details')).not.toHaveAttribute('open');
  });

  it('makes no network call and persists nothing but the dismissed flag (G1, G3)', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const xhr = vi.spyOn(XMLHttpRequest.prototype, 'open');
    render(<VisibilityPanel />);
    fireEvent.click(screen.getByRole('button', { name: TOGGLE }));
    await screen.findByText('Time zone');
    expect(localStorage.length).toBe(0);
    fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull());
    expect(localStorage.length).toBe(1);
    expect(localStorage.getItem(VISIBILITY_DISMISSED_KEY)).toBe('1');
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(xhr).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('stays hidden once dismissed, but remains available in Settings (G5)', () => {
    localStorage.setItem(VISIBILITY_DISMISSED_KEY, '1');
    const first = render(<VisibilityPanel />);
    expect(screen.queryByRole('button', { name: TOGGLE })).toBeNull();
    first.unmount();
    render(<VisibilityPanel permanent />);
    expect(screen.getByRole('button', { name: TOGGLE })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Hide' })).toBeNull();
  });
});
