# ATT&CK Benchmark Evaluation Results

- Analysis mode: Deterministic-only
- Labeled samples evaluated: 2
- Minimum 10-scenario target met: no
- Metrics describe only this labeled dataset; they are not a claim of real-world performance.

## Detection rule performance

- Scenarios with labels evaluated: 2
- TP / FP / FN: 5 / 0 / 0
- Precision: 1.000
- Recall: 1.000
- F1: 1.000
- Exact-match accuracy: 1.000

## ATT&CK mapping performance

- Scenarios with labels evaluated: 2
- TP / FP / FN: 4 / 0 / 3
- Precision: 1.000
- Recall: 0.571
- F1: 0.727
- Exact-match accuracy: 0.500

- Techniques evaluated: 7

| Technique | TP | FP | FN | TN | Precision | Recall | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|
| T1003.001 | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| T1027 | 0 | 0 | 1 | 1 | 0.000 | 0.000 | 0.500 |
| T1033 | 0 | 0 | 1 | 1 | 0.000 | 0.000 | 0.500 |
| T1053.005 | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| T1059.001 | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| T1069.002 | 0 | 0 | 1 | 1 | 0.000 | 0.000 | 0.500 |
| T1547.001 | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |

## Per-scenario results

| Scenario | Detection expected | Detection predicted | Detection FP | Detection FN | Techniques expected | Techniques predicted | Mapping FP | Mapping FN |
|---|---|---|---|---|---|---|---|---|
| synthetic-office-powershell-chain (`scenarios/office_powershell_chain.json`) | `sysmon-lsass-process-access`, `sysmon-office-spawns-interpreter`, `sysmon-powershell-encoded-command`, `sysmon-registry-run-key`, `sysmon-schtasks-create` | `sysmon-lsass-process-access`, `sysmon-office-spawns-interpreter`, `sysmon-powershell-encoded-command`, `sysmon-registry-run-key`, `sysmon-schtasks-create` | none | none | `T1003.001`, `T1027`, `T1033`, `T1053.005`, `T1059.001`, `T1069.002`, `T1547.001` | `T1003.001`, `T1053.005`, `T1059.001`, `T1547.001` | none | `T1027`, `T1033`, `T1069.002` |
| synthetic-benign-process-baseline (`scenarios/benign_process_baseline.json`) | none | none | none | none | none | none | none | none |
