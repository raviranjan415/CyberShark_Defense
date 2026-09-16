import { describe, it, expect, beforeEach } from 'vitest';
import { useSoarStore } from './soarStore';

describe('SOAR Store (Automated Incident Response)', () => {
  beforeEach(() => {
    useSoarStore.setState({
      activeModalAction: null,
      isApprovalModalOpen: false,
      isLoading: false,
    });
  });

  it('initializes with mock actions and closed modal', () => {
    const state = useSoarStore.getState();
    expect(state.actions.length).toBeGreaterThan(0);
    expect(state.isApprovalModalOpen).toBe(false);
    expect(state.activeModalAction).toBeNull();
  });

  it('opens and closes the approval modal properly', () => {
    const action = useSoarStore.getState().actions[0];
    useSoarStore.getState().openApprovalModal(action);

    expect(useSoarStore.getState().isApprovalModalOpen).toBe(true);
    expect(useSoarStore.getState().activeModalAction?.id).toBe(action.id);

    useSoarStore.getState().closeApprovalModal();
    expect(useSoarStore.getState().isApprovalModalOpen).toBe(false);
    expect(useSoarStore.getState().activeModalAction).toBeNull();
  });
});
