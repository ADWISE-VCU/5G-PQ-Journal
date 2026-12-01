# Measured data of the revision

Each folder holds the raw runs and the summaries behind one new table of the paper.
Summary files give n, mean, median, standard deviation and the 95% confidence interval. Times are in ms unless stated.

## table09_hybrid_certificates
Table 9. Hybrid certificates, one desktop machine, client and server in separate network namespaces, 100 set-ups per cell.

- `hybrid_summary.csv`: one row per pairing, key exchange and verification mode.
  - `classical`: the hybrid certificate is verified as a legacy peer would.
  - `both`: conjunctive verification with the PQ proof.
  - `tunnel_total_*`: TCP connect until the tunnel interface is configured.
  - `tunnel_tls_*` and `tunnel_pq_*`: the TLS handshake and the PQ proof.
  - `hs_bytes_*`: bytes in each direction.

## table10_tpm_custody
Table 10. One laptop with an Intel PTT firmware TPM. The IBM TPM 2.0 simulator ran on the same laptop. `laptop_info.txt` gives the hardware.

- `a_key_recovery/`: Table 10(a).
  - `tpm_bench_hw*`: hardware TPM, without and with a PCR 7 policy.
  - `tpm_bench_sim*`: simulator.
  - Each step is timed separately: load, session, unseal, flush, decrypt, sign, wipe and attestation.
- `b_tunnel_setup/`: Table 10(b). A complete mutual tunnel set-up with X25519MLKEM768, conjunctive hybrid authentication and attestation required.
  - `lap_none_*`: the key is in a plain file.
  - `lap_sim_*`: the key is sealed in the simulator.
  - `lap_hw_*`: the key is sealed in the hardware TPM.

## table13_attacks
Table 13. Each row lists the expected and the observed outcome.

- `hybrid_tests_*.txt`: downgrade, signature substitution, wrong CA, replayed and reflected PQ proof. There is one file per hybrid pairing.
- `tpm_tests_hw.*` and `tpm_tests_sim.*`: key files copied to another TPM, modified, or used in another PCR state, and replayed attestation.
- `ma4_attacks.csv`: all message tests. Changed or replayed TLS records (M1a, M1b, M2), certificates from another CA (M3a, M3b), a LAN outsider without and with the interface guard (M4a, M4b), and a compromised CP host (M5).
- `mv_attacks.csv`: a repeat of M1a, M3a, M4a and M4b after the interface guard was added.

## table14_recovery
Table 14. Open5GS with seven CP functions that register with the NRF through one tunnel (Falcon-512, X25519MLKEM768). There are 5 repetitions per event. Times are in seconds.

- `with_tunnel.csv` and `with_tunnel_log.txt`: the five failure events.
- `without_tunnel.csv` and `without_tunnel_log.txt`: the control without the tunnel.
