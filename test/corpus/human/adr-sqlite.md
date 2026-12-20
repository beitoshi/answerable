# ADR 004: Store local receipts in SQLite

We chose SQLite instead of Postgres for the local desktop cache. Running a local daemon would add setup friction for solo users who only check one repo at a time.

Tradeoff: concurrent writes from multiple CI jobs require WAL mode, and cross-machine sync is out of scope.
