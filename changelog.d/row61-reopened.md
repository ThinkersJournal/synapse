Changed: ROADMAP row 61 reopened: stall.rs still fails 61 of 128 under 32 copies plus 32 burners

Re-ran the row-61 loop at 2752cf6b: 61 of 128 failed (0 of 40 at 8 copies, no burners). Same early-notice mechanism as before; the 2 s margin does not survive that load on today's box. Test-side only; the daemon is unchanged.
