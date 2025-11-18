-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION pg_argon2id" to load this file. \quit

--
-- argon2id_hash: Generate an Argon2id hash from a plaintext password
--
-- This function generates a secure hash of a password using the Argon2id
-- algorithm. It supports customizable parameters for security tuning.
--
-- Parameters:
--   password     - The plaintext password to hash (required)
--   salt_length  - Length of random salt in bytes (default: 16)
--   time_cost    - Number of iterations (default: 3)
--   memory_cost  - Memory usage in KiB (default: 262144 = 256 MB)
--   parallelism  - Number of parallel threads (default: 4)
--
-- Returns: Encoded hash string in Argon2 format
--
-- Example:
--   SELECT argon2id_hash('my_secret_password');
--   SELECT argon2id_hash('my_secret_password', 16, 4, 524288, 8);
--
CREATE FUNCTION argon2id_hash(
    password text,
    salt_length integer DEFAULT 16,
    time_cost integer DEFAULT 3,
    memory_cost integer DEFAULT 262144,
    parallelism integer DEFAULT 4
)
RETURNS text
AS 'MODULE_PATHNAME', 'pg_argon2id_hash'
LANGUAGE C STRICT IMMUTABLE;

COMMENT ON FUNCTION argon2id_hash(text, integer, integer, integer, integer) IS
'Generate an Argon2id hash from a plaintext password with customizable parameters';

--
-- argon2id_verify: Verify a password against an Argon2id hash
--
-- This function verifies whether a plaintext password matches a given
-- Argon2id hash. The hash contains all necessary parameters (salt, costs).
--
-- Parameters:
--   password - The plaintext password to verify (required)
--   hash     - The encoded Argon2id hash to check against (required)
--
-- Returns: true if password matches, false otherwise
--
-- Example:
--   SELECT argon2id_verify('my_secret_password', '$argon2id$v=19$m=262144...');
--
CREATE FUNCTION argon2id_verify(
    password text,
    hash text
)
RETURNS boolean
AS 'MODULE_PATHNAME', 'pg_argon2id_verify'
LANGUAGE C STRICT IMMUTABLE;

COMMENT ON FUNCTION argon2id_verify(text, text) IS
'Verify a plaintext password against an Argon2id hash';
