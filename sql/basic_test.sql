-- Basic functionality tests for pg_argon2id

-- Load the extension
CREATE EXTENSION pg_argon2id;

-- Test 1: Basic hash generation with default parameters
SELECT length(argon2id_hash('test_password')) > 0 AS hash_generated;

-- Test 2: Hash generation produces different results for same password
-- (due to random salt)
SELECT argon2id_hash('same_password') != argon2id_hash('same_password') AS different_salts;

-- Test 3: Verify correct password
WITH hash_test AS (
    SELECT argon2id_hash('my_secret_password') AS hash
)
SELECT argon2id_verify('my_secret_password', hash) AS correct_password
FROM hash_test;

-- Test 4: Verify incorrect password
WITH hash_test AS (
    SELECT argon2id_hash('my_secret_password') AS hash
)
SELECT argon2id_verify('wrong_password', hash) AS incorrect_password
FROM hash_test;

-- Test 5: Hash format check (should start with $argon2id$)
SELECT substring(argon2id_hash('test') from 1 for 10) AS hash_prefix;

-- Test 6: Empty password handling
SELECT length(argon2id_hash('')) > 0 AS empty_password_hash;

-- Test 7: Unicode password support
SELECT length(argon2id_hash('пароль123')) > 0 AS unicode_password;

-- Test 8: Long password support
SELECT length(argon2id_hash(repeat('a', 100))) > 0 AS long_password;

-- Cleanup
DROP EXTENSION pg_argon2id;
