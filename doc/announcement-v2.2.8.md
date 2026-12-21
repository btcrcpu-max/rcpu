# RCPU Core v2.2.8 — v5 FRI transcript binding

v2.2.8 hardens the PQCT v5 proof transcript. It does not change the v5 wire
format, activation heights or CT sunset schedule.

- v5 FRI query challenges now bind a digest of the outer STARK transcript
  (statement, context, constraint weights and trace/quotient/l commitments).
- v4 verification is unchanged.
- Testnet v5 is scheduled at 40000; testnet nodes must upgrade before that
  height.
- FRI mask/l_root grinding and the overall v5 soundness proof remain formal
  review items; this is not an external audit.

CT wallet cutoff remains 38560; CT sunset remains 40000.
