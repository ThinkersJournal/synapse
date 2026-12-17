Changed: take configurant 0.14.1 and repin coderipper portfolio to v0.52.4

synapsed moves configurant 0.11.4 -> 0.14.1. The 0.14 break only touches users of configurant's `persistant` feature; synapsed enables only `ports`, so no source change. serde_json is already 1.0.157 in the lock. The portfolio workflow pin moves to coderipper v0.52.4 (2cd65692).
