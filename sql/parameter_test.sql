-- Parameter validation tests for pg_argon2id

-- Load the extension
CREATE EXTENSION pg_argon2id;

-- Test 1: Custom salt length
SELECT length(argon2id_hash('password', 32)) > 0 AS custom_salt;

-- Test 2: Custom time cost
SELECT length(argon2id_hash('password', 16, 4)) > 0 AS custom_time;

-- Test 3: Custom memory cost (512 MB = 524288 KiB)
SELECT length(argon2id_hash('password', 16, 3, 524288)) > 0 AS custom_memory;

-- Test 4: Custom parallelism
SELECT length(argon2id_hash('password', 16, 3, 262144, 8)) > 0 AS custom_parallelism;

-- Test 5: All custom parameters
SELECT length(argon2id_hash('password', 24, 4, 524288, 6)) > 0 AS all_custom;

-- Test 6: Verify with custom parameters
WITH hash_test AS (
    SELECT argon2id_hash('test', 32, 4, 524288, 8) AS hash
)
SELECT argon2id_verify('test', hash) AS verify_custom_params
FROM hash_test;

-- Test 7: Invalid salt length (too small) - should fail
SELECT argon2id_hash('password', 4) AS invalid_salt_small;

-- Test 8: Invalid salt length (too large) - should fail
SELECT argon2id_hash('password', 64) AS invalid_salt_large;

-- Test 9: Invalid time cost (too small) - should fail
SELECT argon2id_hash('password', 16, 0) AS invalid_time_small;

-- Test 10: Invalid time cost (too large) - should fail
SELECT argon2id_hash('password', 16, 20) AS invalid_time_large;

-- Test 11: Invalid memory cost (too small) - should fail
SELECT argon2id_hash('password', 16, 3, 1024) AS invalid_memory_small;

-- Test 12: Invalid parallelism (too small) - should fail
SELECT argon2id_hash('password', 16, 3, 262144, 0) AS invalid_parallelism_small;

-- Test 13: Invalid parallelism (too large) - should fail
SELECT argon2id_hash('password', 16, 3, 262144, 32) AS invalid_parallelism_large;

-- Cleanup
DROP EXTENSION pg_argon2id;
