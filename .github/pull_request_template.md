## Summary

What changed, and why:

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Model / data change
- [ ] Documentation / brand
- [ ] CI / tooling

## Checks

- [ ] `python3 tests/run_tests.py` passes (paste output or confirm "ALL CHECKS PASSED")
- [ ] `node --check` passes on every touched JavaScript file
- [ ] Extension still loads unpacked at `chrome://extensions` with no errors
- [ ] Privacy: no new network call; or the RDAP exception is unchanged / disclosed in UI
- [ ] If features changed: Python and JS mirrors updated together, `docs/FEATURE_SPEC.md` updated, parity tests pass
- [ ] If UI changed: screenshots attached; 360 px layout and `prefers-reduced-motion` checked; focus visible; verdict is icon + words, never colour alone
- [ ] If metrics are quoted: copied from `ml/artifacts/metrics.json` / `report.md` and labelled with the dataset (synthetic vs real)
- [ ] No real feed files, secrets, or personal data included
