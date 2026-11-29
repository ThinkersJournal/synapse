Changed: configurant 0.7.2 to 0.8.6

`synapsed` now depends on configurant 0.8 (was 0.7), taking every release from 0.7.3 to 0.8.6, including the 0.8.0
persistant 0.17 line. synapsed uses only `Loader`, `Origin` and `Schema` (`crates/synapsed/src/settings.rs`), and none of
the 0.8.x changelog entries touch those; CI builds and tests the workspace green on this head. No change for a user.

— lane: synapse
