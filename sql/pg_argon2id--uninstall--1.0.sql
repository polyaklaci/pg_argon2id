-- Uninstall script for pg_argon2id extension

DROP FUNCTION IF EXISTS argon2id_verify(text, text);
DROP FUNCTION IF EXISTS argon2id_hash(text, integer, integer, integer, integer);
