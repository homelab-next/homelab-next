# schemas/exercise

`chain.schema.json` is the reviewed chain file that `hnx exercise run` accepts (ADR-0064,
decision 4). The loader (`homelabnext/exercise/chain.py`) also refuses what JSON Schema cannot
express: an ability outside the allow list, a step whose technique, tactic or platform differs
from that list, and an ability named twice.
