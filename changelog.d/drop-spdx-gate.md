Changed: drop the spdx_gate.py copy; SUP-016 (coderipper 0.52.4) is the only licence-header gate

Removes .github/spdx_gate.py and its two CI steps, raises the SUP-016 install from 0.48.27 to 0.52.4, empties the expected-notice list in .coderipper.toml, and points the developer guide at the coderipper command. The last copy licence-tools waited on.
