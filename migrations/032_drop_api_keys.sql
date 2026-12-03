-- API keys feature removed (keys could be created but nothing in the backend
-- ever accepted them). Run AFTER the new backend is deployed — the old backend
-- still reads/writes this table.
DROP TABLE IF EXISTS api_keys;
