# Algorithm names

PQ-Proof finds algorithms by name. A pass means that no name it knows was left where it should not be. It does not mean that the tree has no other classical cryptography.

`pqlite/names.py` holds one table of names. It is read name by name: a name counts only when all of it resolves into pieces of the table, whatever the separators (`-`, `_`, `.` or none) and the case. Names of two or three letters need one case and no separator inside (`DH` or `dh`, not `Dh` or `d.h`). The older pattern rules in `scan/cbom-scan.sh`, `pqlite/scan.py` and `scan/residue.sh` still run beside it, and the table only adds blocking rows to theirs. Rows that came from the table have the source `이름표` (name table) in the CBOM tables.

## What the table knows

The first column says what a name does when it stands in a string of a code file or on a line of a configuration file.

| What it does | Examples of each family |
|---|---|
| Blocks: classical signature or encryption | `RSA`, `SHA256withRSA`, `DSA`, `ssh-dss`, `ECDSA`, `Ed25519`, `Ed448`, `EdDSA`, `ES256`, `RS256`, `PS256`, `KCDSA`, `EC-KCDSA`, `ElGamal`, `ECIES`, `SM2`, `SM9`, `GOST3410`, `ECGOST3410-2012-256`, `ECNR`, `DSTU4145`, `ECCSI` |
| Blocks: finite-field Diffie-Hellman without a named TLS group, X3DH and anonymous ECDH | `DH`, `DHE`, `DiffieHellman`, `diffie-hellman-group14-sha256`, `FFDH`, `ffdhe1024`, `FFMQV`, `X3DH`, `DHKEM`, `TLS_ECDH_anon_WITH_NULL_SHA` |
| Blocks unless a hybrid rule of [DESIGN.md](../DESIGN.md#allow-rules) allows the line | `X25519`, `X448`, `XDH`, `ECDH`, `ECDHE`, `ECMQV`, `MQV`, `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` |
| Blocks: post-quantum below category 3 | `ML-KEM-512`, `ML-DSA-44`, `SLH-DSA-SHA2-128s`, `slh_dsa_sha2_256_prehash_sha2_128f`, `Kyber512`, `Dilithium2`, `Falcon-512`, `FN-DSA-512` |
| Never blocks by itself | `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-192s`, `slh_dsa_pure_shake_256f`, `FN-DSA-1024` |

A name that joins a post-quantum and a classical part (`X25519MLKEM768`, `MLDSA65-ECDSA-P256`) adds no row. The hybrid and composite rules decide on it, unless a part is below category 3 (`X25519MLKEM512`) or plain Diffie-Hellman: then it blocks. Curve names (`secp256r1`, `P-256`) and `EC` add no row either, because they do not say what they are used for. A TLS cipher suite name is one name: `TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384` is read as `DHE` and `RSA`.

These names used to be read as classical DSA and no longer block, if the line holds nothing else (post-quantum names of category 3 or higher alone in every string or in the whole value, one call at most) and it is no list of TLS groups: `ml_dsa_65`, `ml_dsa_87`, and complete SLH-DSA names with a 192 or 256 parameter set such as `slh_dsa_sha2_192s`, `slh_dsa_pure_sha2_192s`, `SLHDSA-SHA2-192s` and `SLHDSAParameters.sha2_192s`.

## What it misses

- Families that are not in the table: BLS signatures, SRP, SPAKE2, J-PAKE, OPAQUE, the OpenSSL short form `ADH` for anonymous Diffie-Hellman, and any name nobody has added yet. A name with one unknown part (`MyRSAHelper`, `acme-dh-v2`) is not read at all. The pattern rules may still find it.
- Names in code that are not inside a string on one line, such as identifiers and strings over several lines. The pattern rules read those.
- Object identifiers written as numbers, `PSS` alone and rare curve names. The pattern rules know the most common identifiers.
- Files over the size limit (`MAX_FILE_MIB`, 1 MiB by default). The shell scanners still read those.
- A string, or the unquoted part of a configuration line, with three or more plain words that are not in the table is read as a sentence and adds nothing. A shell command with several plain arguments can read as one.
- `DH` in a list with three or more other two-letter codes (countries, processor registers), `!DH` and `:-DH` in an OpenSSL cipher string, and format specifiers such as `%dh` are not taken for Diffie-Hellman. Neither are paths (`/api/v1/dh`), variables (`$dh`, `{dh}`, `dh=` in a shell script), settings turned off (`dh: false`) and lists that SSH takes out of its defaults (`KexAlgorithms -...`).
- `DSS` alone (PCI DSS) and `ies`, `rs1` and `sm2` in lower case are not read.
- `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms` lines are skipped: they list what is turned off. A value that continues on the next line is read, and it can block.
- A classical key exchange name on a line close to ML-KEM is allowed as a hybrid, even when the line itself has only the classical name. See "Hybrid" in [DESIGN.md](../DESIGN.md#allow-rules) and [Limits](../DESIGN.md#limits).

If a name blocks and you must keep it, write it in an [allowlist](allowlist.md) with the reason.
