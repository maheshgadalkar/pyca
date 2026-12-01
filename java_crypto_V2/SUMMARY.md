# Crypto scanner test corpus V2 — summary

| language | files | lines | marked lines | USED | UNUSED | DEAD | COMMENT | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| java_crypto | 49 | 8119 | 2694 | 2173 | 185 | 36 | 137 | 163 |
| **total** | 49 | 8119 | 2694 | 2173 | 185 | 36 | 137 | 163 |

## Scenario coverage (file present per language)

| # | scenario | java |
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

### java_crypto
- `java_crypto/.env` — 13 lines
- `java_crypto/README.md` — 64 lines
- `java_crypto/S01_HashAllAlgorithms.java` — 206 lines
- `java_crypto/S02_HashVariableDriven.java` — 258 lines
- `java_crypto/S03_SameApiMultipleAlgos.java` — 185 lines
- `java_crypto/S04_HelperDigests.java` — 61 lines
- `java_crypto/S04_ImportStyles.java` — 174 lines
- `java_crypto/S05_MacAll.java` — 275 lines
- `java_crypto/S06_KdfPasswordHashing.java` — 346 lines
- `java_crypto/S07_SymmetricAll.java` — 324 lines
- `java_crypto/S08_AsymmetricAll.java` — 312 lines
- `java_crypto/S09_PostQuantum.java` — 288 lines
- `java_crypto/S10_RandomAndTokens.java` — 171 lines
- `java_crypto/S11_TlsSshProtocols.java` — 210 lines
- `java_crypto/S12_CertsKeysKeystores.java` — 262 lines
- `java_crypto/S13_ConfigDriven.java` — 219 lines
- `java_crypto/S13_RuntimeSettings.java` — 83 lines
- `java_crypto/S14_ConsumerA.java` — 52 lines
- `java_crypto/S14_ConsumerB.java` — 57 lines
- `java_crypto/S14_CrossFile.java` — 23 lines
- `java_crypto/S14_CryptoConfig.java` — 43 lines
- `java_crypto/S14_CryptoHelper.java` — 78 lines
- `java_crypto/S15_RealisticApiService.java` — 278 lines
- `java_crypto/S16_PatternsOop.java` — 259 lines
- `java_crypto/S17_ControlFlowDeadCode.java` — 155 lines
- `java_crypto/S18_FalsePositives.java` — 190 lines
- `java_crypto/S19_CommentsAndStrings.java` — 88 lines
- `java_crypto/S20_PermutationMatrix.java` — 203 lines
- `java_crypto/S21_LegacyMigration.java` — 151 lines
- `java_crypto/S22_ThirdPartyLibs.java` — 231 lines
- `java_crypto/S23_TestsAndFixtures.java` — 168 lines
- `java_crypto/S24_AsyncConcurrency.java` — 202 lines
- `java_crypto/S25_StringBuilding.java` — 157 lines
- `java_crypto/S26_EnvAndCli.java` — 92 lines
- `java_crypto/S27_SingleLineCommented.java` — 60 lines
- `java_crypto/S28_MultiLineCommented.java` — 75 lines
- `java_crypto/S29_MixedLiveAndCommented.java` — 84 lines
- `java_crypto/S30_RealworldDukptPayment.java` — 204 lines
- `java_crypto/S31_RealworldUtilityClass.java` — 487 lines
- `java_crypto/S32_RealworldEcLibrary.java` — 579 lines
- `java_crypto/S33_UppercaseExtension.Java` — 42 lines
- `java_crypto/S34_JwtJoseTokens.java` — 155 lines
- `java_crypto/S35_CloudKmsVault.java` — 149 lines
- `java_crypto/S36_DatabaseAndStorage.java` — 161 lines
- `java_crypto/application.properties` — 31 lines
- `java_crypto/pom.xml` — 77 lines
- `java_crypto/config/crypto.ini` — 43 lines
- `java_crypto/config/crypto.json` — 52 lines
- `java_crypto/config/crypto.yaml` — 42 lines

## Validation

No line carries two different tags.

Source files without any marker (expected only for pure config/build files):
- java_crypto/pom.xml
- java_crypto/config/crypto.json
