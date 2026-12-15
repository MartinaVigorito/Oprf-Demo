<!-- SPDX-License-Identifier: Apache-2.0 -->
# PQ-VeriTwin demo: an OPRF as a person-controlled gate

Classical baseline of the PQ-VeriTwin project (Open Science Foundation call,
research line 02). The person's wallet is the client of a verifiable, partially
oblivious OPRF (2Hash-DH style over ristretto255, with a DLEQ proof). Data hosts
receive her data only through pseudonyms that the wallet releases after:

1. **attestation**: the host's build and model hash match the expected values,
   and the service's attested key commitment matches its public key;
2. **agent confinement**: the tag is in the requesting agent's capability;
3. **proof check**: a zero-knowledge (DLEQ) proof shows the service used its
   published key and the declared tag.

Every release is written to a hash-linked log on the person's device.

## Run (one command)

    make reproduce

or `pip install -r requirements.txt && python3 demo.py`. The demo uses only
synthetic data, runs honest evaluations, then injects five faults (undeclared
tag, wrong model hash, personal key, wrong tag, forged output) and a log
tampering. Expected last line: `ALL CHECKS PASSED`.

## Status

Research prototype, not RFC 9497 compliant, not for production. Attestation is
simulated. The project replaces this classical OPRF with a post-quantum one,
since 2Hash-DH's key is recoverable by a quantum computer.

## Licence

Apache-2.0.
