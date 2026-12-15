# SPDX-License-Identifier: Apache-2.0
"""Classical baseline of the PQ-VeriTwin gate.

A verifiable, partially oblivious OPRF (2Hash-DH style, over ristretto255,
with a Chaum-Pedersen DLEQ proof) used as the only gate to a person's data.
This is the classical baseline that the project will replace with a
post-quantum OPRF; it is a research prototype, not RFC 9497 compliant.
"""
import hashlib, json, secrets
from oblivious.ristretto import point, scalar

L = 2**252 + 27742317777372353535851937790883648493  # group order
G = point.base(scalar.from_int(1))

def to_int(s): return int.from_bytes(bytes(s), "little")
def sc(n): return scalar.from_int(n % L)
def H(*parts):
    h = hashlib.sha512()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        h.update(len(b).to_bytes(4, "big") + b)
    return h.digest()
def hash_to_scalar(*parts): return int.from_bytes(H(*parts), "little") % L
def hash_to_point(*parts): return point.hash(H(b"H1", *parts))

# ---------------------------------------------------------------- server
class PseudonymService:
    """OPRF server: holds k, publishes K = k*G, answers with a DLEQ proof."""
    def __init__(self, attested_build="svc-build-v1"):
        self.k = secrets.randbelow(L - 1) + 1
        self.public_key = sc(self.k) * G
        self.attestation = {"build": attested_build,
                            "key_commitment": bytes(self.public_key).hex()}
    def tweaked_key(self, tag): return (self.k + hash_to_scalar(b"tag", tag)) % L
    def evaluate(self, blinded, tag, key_override=None):
        t = key_override if key_override is not None else self.tweaked_key(tag)
        z = sc(pow(t, -1, L)) * blinded            # Z = t^{-1} * B
        T = sc(t) * G
        # DLEQ proof that log_G(T) == log_Z(B), i.e. B = t*Z and T = t*G
        r = secrets.randbelow(L - 1) + 1
        a1, a2 = sc(r) * G, sc(r) * z
        c = hash_to_scalar(b"dleq", G, T, z, blinded, a1, a2)
        s = (r - c * t) % L
        return z, (c, s)

# ---------------------------------------------------------------- client
class Wallet:
    """OPRF client on the person's device: the only gate to her data."""
    def __init__(self, identifier, service_public_key, expected_builds):
        self.secret = secrets.token_bytes(32)        # held only by the person
        self.identifier = identifier
        self.K = service_public_key                  # published commitment to k
        self.expected = expected_builds              # reproducible-build / model hashes
        self.capabilities = {}                       # agent -> allowed tags
        self.log = []                                # hash-linked access log

    def grant(self, agent, tags): self.capabilities[agent] = set(tags)

    def _append(self, entry):
        prev = self.log[-1]["hash"] if self.log else "0" * 64
        entry = dict(entry, prev=prev)
        entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        self.log.append(entry)

    def verify_log(self):
        prev = "0" * 64
        for e in self.log:
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["prev"] != prev or hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True

    def request_pseudonym(self, service, agent, tag, host_attestation, misbehave=None):
        # 1. agent confinement
        if tag not in self.capabilities.get(agent, set()):
            return None, "refused: tag not in agent capability"
        # 2. attestation before data leave
        exp = self.expected.get(host_attestation.get("host"))
        if exp is None or host_attestation.get("build") != exp["build"] or host_attestation.get("model") != exp["model"]:
            return None, "refused: host attestation mismatch"
        if service.attestation["key_commitment"] != bytes(self.K).hex():
            return None, "refused: service key not bound to its attestation"
        # 3. blinded OPRF evaluation with proof
        x = self.secret + self.identifier.encode()
        P = hash_to_point(x, tag)
        r = secrets.randbelow(L - 1) + 1
        B = sc(r) * P
        override = None
        if misbehave == "personal_key":
            override = secrets.randbelow(L - 1) + 1
        if misbehave == "wrong_tag":
            override = service.tweaked_key(tag + "-other")
        z, (c, s) = service.evaluate(B, tag, key_override=override)
        if misbehave == "forged_output":
            z = hash_to_point(b"forged")
        T = self.K + sc(hash_to_scalar(b"tag", tag)) * G   # key the person expects
        a1 = sc(s) * G + sc(c) * T
        a2 = sc(s) * z + sc(c) * B
        if hash_to_scalar(b"dleq", G, T, z, B, a1, a2) != c:
            return None, "detected: proof invalid (wrong key, wrong tag or forged output)"
        N = sc(pow(r, -1, L)) * z                          # unblind: t^{-1} * P
        pseudonym = H(b"H2", x, tag, N).hex()[:32]
        self._append({"agent": agent, "tag": tag, "host": host_attestation["host"],
                      "build": host_attestation["build"], "model": host_attestation["model"],
                      "pseudonym": pseudonym, "proof": [str(c), str(s)]})
        return pseudonym, "ok"
