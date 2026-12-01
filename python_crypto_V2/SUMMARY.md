# Crypto scanner test corpus V2 — summary

| language | files | lines | marked lines | USED | UNUSED | DEAD | COMMENT | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| python_crypto | 46 | 6012 | 1701 | 1269 | 232 | 27 | 84 | 89 |
| **total** | 46 | 6012 | 1701 | 1269 | 232 | 27 | 84 | 89 |

## Scenario coverage (file present per language)

| # | scenario | python |
|---|---|:-:|
| s01 | hash_all_algorithms | ✔ |
| s02 | hash_variable_driven | ✔ |
| s03 | same_api_multiple_algos | ✔ |
| s04 | import_styles | ✔ |
| s05 | mac_all | ✔ |
| s06 | kdf_password_hashing | ✔ |
| s07 | symmetric_all | ✔ |
| s08 | asymmetric_all | ✔ |
| s09 | post_quantum | ✔ |
| s10 | random_and_tokens | ✔ |
| s11 | tls_ssh_protocols | ✔ |
| s12 | certs_keys_keystores | ✔ |
| s13 | config_driven | ✔ |
| s14 | cross_file | ✔ |
| s15 | realistic_api_service | ✔ |
| s16 | patterns_oop | ✔ |
| s17 | control_flow_dead_code | ✔ |
| s18 | false_positives | ✔ |
| s19 | comments_and_strings | ✔ |
| s20 | permutation_matrix | ✔ |
| s21 | legacy_migration | ✔ |
| s22 | third_party_libs | ✔ |
| s23 | tests_and_fixtures | ✔ |
| s24 | async_concurrency | ✔ |
| s25 | string_building | ✔ |
| s26 | env_and_cli | ✔ |
| s27 | single_line_commented | ✔ |
| s28 | multi_line_commented | ✔ |
| s29 | mixed_live_and_commented | ✔ |
| s30 | realworld_dukpt_payment | ✔ |
| s31 | realworld_utility_class | ✔ |
| s32 | realworld_ec_library | ✔ |
| s33 | uppercase_extension | ✔ |
| s34 | jwt_jose_tokens | ✔ |
| s35 | cloud_kms_vault | ✔ |
| s36 | database_and_storage | ✔ |

## Files per language

### python_crypto
- `python_crypto/.env` — 9 lines
- `python_crypto/README.md` — 61 lines
- `python_crypto/pyproject.toml` — 34 lines
- `python_crypto/requirements.txt` — 24 lines
- `python_crypto/s01_hash_all_algorithms.py` — 185 lines
- `python_crypto/s02_hash_variable_driven.py` — 245 lines
- `python_crypto/s03_same_api_multiple_algos.py` — 153 lines
- `python_crypto/s04_helper_digests.py` — 34 lines
- `python_crypto/s04_import_styles.py` — 147 lines
- `python_crypto/s05_mac_all.py` — 220 lines
- `python_crypto/s06_kdf_password_hashing.py` — 255 lines
- `python_crypto/s07_symmetric_all.py` — 314 lines
- `python_crypto/s08_asymmetric_all.py` — 272 lines
- `python_crypto/s09_post_quantum.py` — 137 lines
- `python_crypto/s10_random_and_tokens.py` — 118 lines
- `python_crypto/s11_tls_ssh_protocols.py` — 137 lines
- `python_crypto/s12_certs_keys_keystores.py` — 189 lines
- `python_crypto/s13_config_driven.py` — 163 lines
- `python_crypto/s14_cross_file.py` — 42 lines
- `python_crypto/s14_crypto_config.py` — 27 lines
- `python_crypto/s14_digest_helper.py` — 62 lines
- `python_crypto/s15_realistic_api_service.py` — 221 lines
- `python_crypto/s16_patterns_oop.py` — 159 lines
- `python_crypto/s17_control_flow_dead_code.py` — 90 lines
- `python_crypto/s18_false_positives.py` — 142 lines
- `python_crypto/s19_comments_and_strings.py` — 78 lines
- `python_crypto/s20_permutation_matrix.py` — 215 lines
- `python_crypto/s21_legacy_migration.py` — 117 lines
- `python_crypto/s22_third_party_libs.py` — 156 lines
- `python_crypto/s23_tests_and_fixtures.py` — 91 lines
- `python_crypto/s24_async_concurrency.py` — 134 lines
- `python_crypto/s25_string_building.py` — 117 lines
- `python_crypto/s26_env_and_cli.py` — 75 lines
- `python_crypto/s27_single_line_commented.py` — 41 lines
- `python_crypto/s28_multi_line_commented.py` — 44 lines
- `python_crypto/s29_mixed_live_and_commented.py` — 66 lines
- `python_crypto/s30_realworld_dukpt_payment.py` — 156 lines
- `python_crypto/s31_realworld_utility_class.py` — 406 lines
- `python_crypto/s32_realworld_ec_library.py` — 437 lines
- `python_crypto/s33_uppercase_extension.Py` — 27 lines
- `python_crypto/s34_jwt_jose_tokens.py` — 108 lines
- `python_crypto/s35_cloud_kms_vault.py` — 125 lines
- `python_crypto/s36_database_and_storage.py` — 123 lines
- `python_crypto/config/crypto.ini` — 17 lines
- `python_crypto/config/crypto.json` — 25 lines
- `python_crypto/config/crypto.yaml` — 14 lines

## Validation

No line carries two different tags.

Source files without any marker (expected only for pure config/build files):
- python_crypto/pyproject.toml
- python_crypto/requirements.txt
- python_crypto/config/crypto.json
