# Algorithm names

PQ-Proof finds algorithms by name. A pass means that no name it knows was left where it should not be. It does not mean that the tree has no other classical cryptography.

`pqlite/names.py` holds one table of names. It is read name by name: a name counts only when all of it resolves into pieces of the table, whatever the separators (`-`, `_`, `.` or none) and the case. Names of two or three letters need one case and no separator inside (`DH` or `dh`, not `Dh` or `d.h`). The older pattern rules in `scan/cbom-scan.sh`, `pqlite/scan.py` and `scan/residue.sh` still run beside it, and the table only adds rows to theirs. An added row blocks unless an allow rule or `SCOPE` covers it, and it never lifts a block. Rows that came from the table have the source `이름표` (name table) in the CBOM tables.

## What the table knows

The first column says what a name does when it stands in a string of a code file or on a line of a configuration file.

| What it does | Examples of each family |
|---|---|
| Blocks: classical signature or encryption | `RSA`, `SHA256withRSA`, `DSA`, `ssh-dss`, `ECDSA`, `Ed25519`, `Ed448`, `EdDSA`, `ES256`, `RS256`, `PS256`, `KCDSA`, `EC-KCDSA`, `ElGamal`, `ECIES`, `SM2`, `SM9`, `GOST3410`, `ECGOST3410-2012-256`, `ECNR`, `DSTU4145`, `ECCSI` |
| Blocks: finite-field Diffie-Hellman without a named TLS group, X3DH and anonymous ECDH | `DH`, `DHE`, `DiffieHellman`, `diffie-hellman-group14-sha256`, `FFDH`, `ffdhe1024`, `FFMQV`, `X3DH`, `DHKEM`, `TLS_ECDH_anon_WITH_NULL_SHA` |
| Blocks unless a hybrid rule of [DESIGN.md](../DESIGN.md#allow-rules) allows the line | `X25519`, `X448`, `XDH`, `ECDH`, `ECDHE`, `ECMQV`, `MQV`, `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` |
| Blocks: post-quantum below category 3 | `ML-KEM-512`, `ML-DSA-44`, `SLH-DSA-SHA2-128s`, `slh_dsa_sha2_256_prehash_sha2_128f`, `slh_dsa_sha2_256_prehash_sha2_192s` (the hash is too short for the parameter set, FIPS 205 section 10.2.2), `Kyber512`, `Dilithium2`, `Falcon-512`, `FN-DSA-512` |
| Never blocks by itself | `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-192s`, `slh_dsa_pure_shake_256f`, `FN-DSA-1024` |

A name that joins a post-quantum and a classical part (`X25519MLKEM768`, `MLDSA65-ECDSA-P256`) adds no row. The hybrid and composite rules decide on it. It blocks when a part is below category 3 (`X25519MLKEM512`) or plain Diffie-Hellman, and when no such pair exists in those rules (`MLDSA65-SM2`). Curve names (`secp256r1`, `P-256`) and `EC` add no row either, because they do not say what they are used for. A TLS cipher suite name is one name: `TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384` is read as `DHE` and `RSA`.

`ml_dsa_65` and `ml_dsa_87` as the argument of a signature or key generation call (`Signature.getInstance("ml_dsa_65")`), other SLH-DSA names of liboqs and Bouncy Castle there (`slh_dsa_pure_sha2_192s`, `SLHDSAParameters.sha2_192s`), and `SLHDSA-SHA2-192s`, `slhdsa.SHA2_192s`, `HashML-DSA-87` or `HashSLH-DSA-SHA2-192s` in any string, are read as classical DSA and block. The table does not lift that. Write the name as the standard does (`ML-DSA-65`) where you can, or keep the line with an [allowlist](allowlist.md) entry: `{"where": "src/Sign.java:12", "why": "ml_dsa_65 is ML-DSA-65, not DSA", "kind": "false-positive"}`.

## What it misses

- Families that are not in the table: BLS signatures, SRP, SPAKE2, J-PAKE, OPAQUE, the OpenSSL short form `ADH` for anonymous Diffie-Hellman, and any name nobody has added yet. A name with one unknown part (`MyRSAHelper`, `acme-dh-v2`) is not read at all. The pattern rules may still find it.
- Names in code that are not inside a string on one line, such as identifiers and strings over several lines. The pattern rules read those.
- A post-quantum and a classical signature name joined without the separator or the parameter set that the composite rule expects (`MLDSA65ECDSA`, `MLDSAECDSA`), and an unknown key exchange pair in a signature call (`sign("MLKEM768-ECMQV")`).
- A pre-hash SLH-DSA name with a short hash outside a string (`SLHDSAParameters.sha2_256_prehash_sha2_192s`) or with a slash in the hash name (`SHA2-512/256-prehash`).
- Object identifiers written as numbers, `PSS` alone and rare curve names. The pattern rules know the most common identifiers.
- Files over the size limit (`MAX_FILE_MIB`, 1 MiB by default). The shell scanners still read those.
- A string, or the unquoted part of a configuration line, with three or more plain words that are not in the table is read as a sentence and adds nothing. A shell command with several plain arguments can read as one.
- `DH` in a list with three or more other two-letter codes (countries, processor registers), `!DH` and `:-DH` in an OpenSSL cipher string, and format specifiers such as `%dh` are not taken for Diffie-Hellman. Neither are paths (`/api/v1/dh`, `./dh`, `@scope/dh`, `github.com/x/dh`), variables (`$dh`, `{dh}`, `${dh:-0}`, `dh=` in a shell script or Makefile), base64 values that end in `=` or follow `sha256-`, settings turned off (`dh: false`) and lists that SSH takes out of its defaults (`KexAlgorithms -...`).
- `DSS` alone (PCI DSS) and `ies`, `rs1`, `sm2`, `sm9` and `dhu` in lower case are not read.
- `jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms` and `jdk.jar.disabledAlgorithms` lines are skipped: they list what is turned off. A value that continues on the next line is read, and it can block.
- A classical key exchange name on a line close to ML-KEM is allowed as a hybrid, even when the line itself has only the classical name. See "Hybrid" in [DESIGN.md](../DESIGN.md#allow-rules) and [Limits](../DESIGN.md#limits).

## What it reads by mistake

`DH`, `IES`, `RS1`, `SM2` and `SM9` can mean something else: a host or user name (`dh-1`), an amount (`120 DH`), a size (`dh: 200`, `SM2`), a base64 value without `=` at its end. Such a string blocks. Rename it, or keep it as below.

If a name blocks and you must keep it, write it in an [allowlist](allowlist.md) with the reason.
